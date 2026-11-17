// n8n Code node: "Combine Verdict" (Run for Once for All Items). Validates model output, combines it with rules, picks the final verdict.



const BRANDS = {
  microsoft: ['microsoft.com','office.com','live.com','outlook.com','microsoftonline.com','office365.com'],
  paypal: ['paypal.com'],
  google: ['google.com','gmail.com','googlemail.com'],
  apple: ['apple.com','icloud.com'],
  amazon: ['amazon.com','amazon.co.uk'],
  dhl: ['dhl.com'],
  netflix: ['netflix.com'],
  docusign: ['docusign.com','docusign.net'],
  dropbox: ['dropbox.com'],
  linkedin: ['linkedin.com'],
};
const ACTION_POINTS = { log_in_or_verify: 3, send_payment: 3, click_link: 2, open_attachment: 2, reply: 0, other: 0, none: 0 };

const belongsTo = (d, official) => official.some(o => d === o || d.endsWith('.' + o));
const norm = s => String(s ?? '').toLowerCase().replace(/\s+/g, ' ').trim();
const stripEdges = s => s.replace(/^[\s"'“”‘’]+|[\s"'“”‘’.:;,!?]+$/g, '');
const safeText = (s, max) => String(s ?? '')
  .replace(/https?:\/\/\S+/gi, '[link removed]')
  .replace(/[\u0000-\u001F\u007F<>]/g, '')
  .slice(0, max).trim();
const defangDomain = d => d.replace(/\./g, '[.]');

const rulesItems = $('Rules').all();
const out = [];

$input.all().forEach((item, i) => {
  const r = rulesItems[i]?.json ?? {};
  const flags = (r.ruleFlags || []).map(f => ({ ...f, source: 'rules' }));

  const fromStr = String(r.from || '');
  const addr = (fromStr.match(/<([^>]+)>/) || [null, fromStr])[1].trim().toLowerCase();
  const senderDomain = addr.includes('@') ? addr.split('@').pop() : '';

  // Parse the model reply defensively. Raw values stay in local variables
  // and are only used for comparisons, never copied into the output.
  let status = 'ok', feat = null, rawQuote = '', rawOrg = '';
  try {
    if (item.json.error) throw new Error('request failed');
    const parsed = JSON.parse(item.json.message?.content ?? '');
    rawQuote = String(parsed.deadline_or_threat_quote ?? '').slice(0, 300);
    rawOrg = String(parsed.claimed_organization ?? '').slice(0, 100);
    feat = {
      org: safeText(parsed.claimed_organization, 60),
      quote: safeText(parsed.deadline_or_threat_quote, 120),
      action: Object.keys(ACTION_POINTS).includes(parsed.action_requested) ? parsed.action_requested : 'other',
      summary: safeText(parsed.summary, 160),
    };
  } catch (e) {
    status = 'failed';
  }

  let llmPoints = 0;
  const debug = { senderDomain };

  if (status === 'ok') {
    // 1. Claimed organization vs the real sender domain
    const org = norm(rawOrg);
    debug.orgNorm = org;
    if (org && org !== 'none') {
      for (const [brand, domains] of Object.entries(BRANDS)) {
        if (org.includes(brand) && !belongsTo(senderDomain, domains)) {
          flags.push({ id: 'llm_org_mismatch', points: 4, source: 'llm',
            detail: 'Claims ' + brand + '; sender is ' + defangDomain(senderDomain || 'unknown') });
          llmPoints += 4;
          debug.orgMatchedBrand = brand;
          break;
        }
      }
    }

    // 2. The pressure quote must appear in the email itself
    const emailText = norm((r.subject || '') + ' ' + (r.bodyText || ''));
    const quote = stripEdges(norm(rawQuote));
    debug.quoteNorm = quote.slice(0, 80);
    debug.quoteInEmail = quote.length >= 6 && emailText.includes(quote);
    if (quote && quote !== 'none') {
      if (debug.quoteInEmail) {
        flags.push({ id: 'llm_pressure_quote', points: 2, source: 'llm', detail: feat.quote });
        llmPoints += 2;
      } else {
        flags.push({ id: 'llm_ungrounded_quote', points: 0, source: 'llm',
          detail: 'Quote not found in the email; ignored' });
      }
    }

    // 3. The action the email asks for
    debug.action = feat.action;
        const ap = ACTION_POINTS[feat.action] ?? 0;
    if (ap > 0) {
      flags.push({ id: 'llm_action_' + feat.action, points: ap, source: 'llm', detail: feat.action });
      llmPoints += ap;
    }
  } else {
    flags.push({ id: 'llm_unavailable', points: 0, source: 'system',
      detail: 'Model call or parse failed; verdict uses rules only' });
  }

  const ruleScore = r.ruleScore || 0;
  const finalScore = ruleScore + llmPoints;
  const finalVerdict = finalScore >= 8 ? 'phishing' : finalScore >= 3 ? 'suspicious' : 'no_strong_signals';
  const llmVerdict = status !== 'ok' ? 'failed' : llmPoints >= 6 ? 'phishing' : llmPoints >= 3 ? 'suspicious' : 'no_strong_signals';
  const needsReview = status !== 'ok' || finalVerdict === 'suspicious';

  const actions = {
    phishing: [
      'Do not click links or open attachments',
      'Block sender domain ' + defangDomain(senderDomain || 'unknown') + ' at the mail gateway',
      'Search other mailboxes for the same sender and subject, then purge matches',
      'If anyone interacted with it, reset their credentials and revoke active sessions',
    ],
    suspicious: [
      'Hold for Tier 2 review before any user action',
      'Confirm with the apparent sender through a separate channel',
    ],
    no_strong_signals: ['No action needed; keep for the record'],
  };

    let recommendedActions = actions[finalVerdict];
  if (status !== 'ok') {
    const notice = 'AI analysis unavailable (model call failed); verdict is based on rules only';
    recommendedActions = finalVerdict === 'no_strong_signals'
      ? [notice, 'Do not treat as safe: send to manual review until the AI service is restored']
      : [notice, ...actions[finalVerdict]];
  }

  out.push({ json: {
    messageId: r.messageId, from: r.from, subject: r.subject,
    spf: r.spf, dkim: r.dkim, dmarc: r.dmarc, linksDefanged: r.linksDefanged,
    ruleScore, ruleVerdict: r.ruleVerdict,
    llmStatus: status, llmPoints, llmVerdict, llmFeatures: feat,
    finalScore, finalVerdict, needsReview,
    flags, recommendedActions,
    shouldAlert: finalVerdict !== 'no_strong_signals' || needsReview,
  }});
});

return out;
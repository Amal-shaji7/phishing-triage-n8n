// n8n Code node: "Build alert" (Run for Once for All Items). Builds Plain-text defanged alerts.

const defang = s => String(s ?? '')
  .replace(/https?:\/\//gi, m => m.replace(/^http/i, 'hxxp'))
  .replace(/(\w)\.(\w)/g, '$1[.]$2');
const oneLine = s => String(s ?? '').replace(/[\r\n\t]+/g, ' ').slice(0, 200);

const out = [];
for (const item of $input.all()) {
  const r = item.json;
  const label = r.finalVerdict === 'phishing' ? 'PHISHING'
              : r.finalVerdict === 'suspicious' ? 'SUSPICIOUS' : 'REVIEW';

  const subject = `[${label}] Score ${r.finalScore} - ` + defang(oneLine(r.subject)).slice(0, 80);

  const lines = [
    `Verdict: ${String(r.finalVerdict).toUpperCase()}  (score ${r.finalScore} = rules ${r.ruleScore} + AI ${r.llmPoints})`,
    `Needs human review: ${r.needsReview ? 'YES' : 'no'}`,
    `AI analysis: ${r.llmStatus === 'ok' ? 'ok' : 'UNAVAILABLE - rules only'}`,
    '',
    'Sender: ' + defang(oneLine(r.from)),
    'Subject: ' + defang(oneLine(r.subject)),
    `Authentication: SPF=${r.spf} DKIM=${r.dkim} DMARC=${r.dmarc}`,
    '',
    'Indicators:',
    ...(r.flags || [])
      .filter(f => f.points > 0 || f.source === 'system')
      .map(f => ` - [${f.source}] ${f.id} (+${f.points}) ` + defang(oneLine(f.detail)).slice(0, 120)),
    '',
    'Links (defanged, do not click):',
    ...((r.linksDefanged || []).length
      ? r.linksDefanged.slice(0, 10).map(l => ' - ' + oneLine(l))
      : [' - none']),
    '',
    'Recommended next steps:',
    ...(r.recommendedActions || []).map((a, i) => ` ${i + 1}. ${a}`),
    '',
    'Message-ID: ' + oneLine(r.messageId),
    'Automated triage output. Verify before acting.',
  ];

  out.push({ json: { ...r, alertSubject: subject, alertBody: lines.join('\n') } });
}
return out;

// n8n Code node: "Rules" (Run Once for All Items). Deterministic checks and scoring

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
const SHORTENERS = ['bit.ly','tinyurl.com','t.co','goo.gl','ow.ly','is.gd','cutt.ly','rebrand.ly','buff.ly'];
const RISKY_EXT = ['exe','scr','js','vbs','bat','cmd','ps1','lnk','jar','iso','img','html','htm','docm','xlsm','zip','rar','7z'];
const URGENCY = [
  /verify (your )?(account|identity)/i,
  /within \d+ (hours?|minutes?)/i,
  /(account|access).{0,30}(suspend|locked|disabled|terminate)/i,
  /(urgent|immediately|act now|final notice)/i,
  /(confirm|update).{0,20}(password|payment|billing)/i,
  /unusual (sign-?in|activity)/i,
  /gift card|wire transfer/i,
];

const unleet = d => d.replace(/0/g,'o').replace(/1/g,'l').replace(/3/g,'e').replace(/5/g,'s').replace(/@/g,'a');
const hostOf = u => {
  const m = String(u).match(/^https?:\/\/(?:[^@\/?#]*@)?([^\/:?#]+)/i);
  return m ? m[1].toLowerCase() : '';
};
const belongsTo = (domain, official) => official.some(o => domain === o || domain.endsWith('.' + o));
const defang = u => u.replace(/^http/i, 'hxxp').replace(/\./g, '[.]');

const out = [];
for (const item of $input.all()) {
  const m = item.json;
  const flags = [];
  const add = (id, points, detail) => flags.push({ id, points, detail });

  const fromStr = String(m.from || '');
  const addr = (fromStr.match(/<([^>]+)>/) || [null, fromStr])[1].trim().toLowerCase();
  const senderDomain = addr.includes('@') ? addr.split('@').pop() : '';
  const displayName = fromStr.replace(/<[^>]*>/, '').replace(/["']/g, '').trim().toLowerCase();

  // Authentication
  if (m.spf === 'fail' || m.spf === 'softfail') add('spf_fail', 3, 'SPF ' + m.spf);
  if (m.dkim === 'fail') add('dkim_fail', 3, 'DKIM fail');
  if (m.dkim === 'none') add('dkim_none', 1, 'No DKIM signature');
  if (m.dmarc === 'fail') add('dmarc_fail', 4, 'DMARC fail');

  // Brand impersonation (sender)
  for (const [brand, domains] of Object.entries(BRANDS)) {
    const official = belongsTo(senderDomain, domains);
    if (displayName.includes(brand) && !official)
      add('brand_display_mismatch', 4, `Display name mentions ${brand}, sender domain is ${senderDomain}`);
    if (!official && unleet(senderDomain).includes(brand))
      add('lookalike_sender_domain', 4, `${senderDomain} resembles ${brand}`);
  }

  // Links
  const links = Array.isArray(m.links) ? m.links : [];
  const seen = new Set();
  for (const u of links) {
    const host = hostOf(u);
    if (!host || seen.has(host)) continue;
    seen.add(host);
    if (SHORTENERS.includes(host)) add('url_shortener', 2, host);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) add('ip_address_url', 3, host);
    if (host.includes('xn--')) add('punycode_domain', 3, host);
    if (u.toLowerCase().startsWith('http://')) add('insecure_link', 1, host);
    for (const [brand, domains] of Object.entries(BRANDS)) {
      if (!belongsTo(host, domains) && unleet(host).includes(brand))
        add('lookalike_link_domain', 4, `${host} resembles ${brand}`);
    }
  }

  // Urgency and credential language
  const text = (m.subject || '') + '\n' + (m.bodyText || '');
  const hits = URGENCY.filter(rx => rx.test(text)).length;
  if (hits > 0) add('urgency_language', Math.min(hits, 3), hits + ' urgency/credential pattern(s)');

  // Attachments
  for (const a of (m.attachments || [])) {
    const name = String(a.name || '').toLowerCase();
    const ext = name.includes('.') ? name.split('.').pop() : '';
    if (RISKY_EXT.includes(ext)) add('risky_attachment', 3, name);
    if (/\.(pdf|docx?|xlsx?|jpe?g|png|txt)\.(exe|scr|js|vbs|bat|cmd|lnk|jar)$/.test(name))
      add('double_extension', 4, name);
  }

  const score = flags.reduce((s, f) => s + f.points, 0);
  const ruleVerdict = score >= 8 ? 'likely_phishing' : score >= 3 ? 'suspicious' : 'no_strong_signals';

  out.push({ json: {
    ...m,
    ruleFlags: flags,
    ruleScore: score,
    ruleVerdict,
    linksDefanged: links.map(defang),
  }});
}
return out;
// n8n Code node: "Extract fields" (Run Once for All Items). Normalizes the email input into a clean record.

const flat = v =>
  Array.isArray(v) ? v.map(flat).join(' | ')
  : (v && typeof v === 'object') ? JSON.stringify(v)
  : String(v ?? '');

const urlRegex = /https?:\/\/[^\s"'<>)]+/gi;
const verdict = (txt, key) => {
  const m = txt.match(new RegExp('\\b' + key + '=(\\w+)', 'i'));
  return m ? m[1].toLowerCase() : 'unknown';
};

const out = [];
for (const item of $input.all()) {
  const e = item.json.body ?? item.json;
  const h = e.header || e.headers || {};
  const hv = k => flat(h[k]);

  const from = typeof e.from === 'string' ? e.from : (e.from?.text ?? flat(e.from) ?? hv('from'));
  const bodyText = typeof e.text === 'string' ? e.text : '';
  const html = typeof e.html === 'string' ? e.html : '';

  const links = [...new Set([
    ...(bodyText.match(urlRegex) || []),
    ...(html.match(urlRegex) || []),
  ])];

  const attachments = Object.values(item.binary || {}).map(b => ({
    name: b.fileName || '',
    type: b.mimeType || '',
    size: b.fileSize ?? null,
  }));

  const auth = hv('authentication-results') || hv('arc-authentication-results');

  out.push({ json: {
    messageId: e.messageId || hv('message-id'),
    from,
    returnPath: hv('return-path'),
    replyTo: hv('reply-to'),
    subject: e.subject || hv('subject'),
    date: flat(e.date),
    bodyText: bodyText.slice(0, 5000),
    links,
    attachments,
    authResults: auth,
    spf: verdict(auth + ' ' + hv('received-spf'), 'spf'),
    dkim: verdict(auth, 'dkim'),
    dmarc: verdict(auth, 'dmarc'),
  }});
}
return out;
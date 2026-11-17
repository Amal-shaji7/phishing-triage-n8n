// n8n Code node: "Prepare log raw" (Run for Once for All Items). Builds the typed row for the triage_log data table.


const out = [];
for (const item of $input.all()) {
  const r = item.json;
  const fromStr = String(r.from || '');
  const addr = (fromStr.match(/<([^>]+)>/) || [null, fromStr])[1].trim().toLowerCase();
  const senderDomain = addr.includes('@') ? addr.split('@').pop() : '';
  const flagIds = (r.flags || [])
    .filter(f => f.points > 0 || f.source === 'system')
    .map(f => f.id).join(',');
  const alerted = r.finalVerdict !== 'no_strong_signals' || r.needsReview === true;

  out.push({ json: {
    logged_at: new Date().toISOString(),
    run_mode: $execution.mode,
    message_id: String(r.messageId || '').slice(0, 200),
    sender_domain: senderDomain.slice(0, 100),
    subject: String(r.subject || '').replace(/[\r\n\t]+/g, ' ').slice(0, 100),
    spf: r.spf, dkim: r.dkim, dmarc: r.dmarc,
    rule_score: r.ruleScore, rule_verdict: r.ruleVerdict,
    llm_status: r.llmStatus, llm_points: r.llmPoints, llm_verdict: r.llmVerdict,
    final_score: r.finalScore, final_verdict: r.finalVerdict,
    needs_review: r.needsReview === true,
    alerted,
    flag_ids: flagIds.slice(0, 500),
  }});
}
return out;
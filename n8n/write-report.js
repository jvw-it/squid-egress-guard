// n8n Code node "Write report". The model's text is an extra: without it the report is still complete.
const { date, total, findings } = $('Check and rate').first().json;
const line = (f) => `- ${f.site}  (${f.device}, ${f.requests} requests${f.reason ? `, ${f.reason}` : ''})`;
const section = (title, list) => (list.length ? [title, ...list.map(line), ''] : []);

let note = 'The local model did not answer. The list above does not depend on it.';
const answer = $input.first().json.message?.content;
if (typeof answer === 'string' && answer.trim()) {
  // Plain text only: no control characters, no links to click
  note = answer.replace(/[^\P{C}\n]/gu, '').replace(/https?:\/\//gi, '').trim().slice(0, 3000);
}

const check = findings.filter((f) => f.check);
const report = [
  `Blocked sites on ${date}: ${total}`,
  '',
  ...section('CHECK THE DEVICE', check),
  ...section('Blocked, no action needed', findings.filter((f) => !f.check)),
  ...(total > findings.length ? [`${total - findings.length} more are not shown.`, ''] : []),
  'EXPLANATION (written by a local AI model, can be wrong)',
  note,
  '',
].join('\n');
return [{ json: { check: check.length, report } }];

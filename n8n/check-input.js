// n8n Code node "Check and rate". Rules decide here, before any model is asked.
const body = $input.first().json.body ?? {};
const SITE = /^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/;
const count = (n) => Math.max(0, Math.min(1e6, Math.trunc(Number(n)) || 0));

const findings = (Array.isArray(body.findings) ? body.findings : [])
  .filter((f) => SITE.test(f?.site) && f.site.length <= 253)
  .slice(0, 50)
  .map((f) => {
    const device = String(f.device).replace(/[^\w.:-]/g, '').slice(0, 40);
    const hours = count(f.hours);
    let reason = '';
    // Nobody surfs on a server: every hit there comes from a program
    if (device === 'server' || device === 'container') reason = 'request from a server or container';
    // A click happens once, a program that calls home comes back
    else if (hours >= 3) reason = `came back in ${hours} different hours`;
    return { device, site: f.site, requests: count(f.requests), hours, check: reason !== '', reason };
  });

const date = /^\d{4}-\d\d-\d\d$/.test(body.date) ? body.date : 'unknown date';
return [{ json: { date, total: count(body.total), findings } }];

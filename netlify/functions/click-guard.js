// Zero-dependency Naver Powerlink Click-Fraud Guard (Netlify Function)
// Resolves real visitor IP and tracks warm-instance repeat Powerlink clicks.

const ipStore = new Map();
const WINDOW_MS = 24 * 60 * 60 * 1000; // 24 hours
const MAX_ENTRIES = 5000;

function getClientIp(headers) {
  const h = {};
  for (const [k, v] of Object.entries(headers || {})) {
    h[k.toLowerCase()] = v;
  }
  const nfIp = (h['x-nf-client-connection-ip'] || '').trim();
  if (nfIp) return nfIp;
  const xff = (h['x-forwarded-for'] || '').split(',')[0].trim();
  if (xff) return xff;
  const clientIp = (h['client-ip'] || '').trim();
  return clientIp || 'unknown';
}

function formatKst(date) {
  try {
    return new Intl.DateTimeFormat('ko-KR', {
      timeZone: 'Asia/Seoul',
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    }).format(date) + ' KST';
  } catch {
    return date.toISOString();
  }
}

function pruneStore(now) {
  if (ipStore.size <= MAX_ENTRIES) return;
  for (const [ip, timestamps] of ipStore.entries()) {
    const recent = timestamps.filter((ts) => now - ts < WINDOW_MS);
    if (recent.length === 0) ipStore.delete(ip);
    else ipStore.set(ip, recent);
  }
}

exports.handler = async (event) => {
  const corsHeaders = {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  };

  if (event.httpMethod === 'GET') {
    return {
      statusCode: 200,
      headers: corsHeaders,
      body: JSON.stringify({ ok: true, status: 'click-guard-active', timestampKst: formatKst(new Date()) }),
    };
  }

  if (event.httpMethod !== 'POST') {
    return {
      statusCode: 405,
      headers: corsHeaders,
      body: JSON.stringify({ ok: false, error: 'Method Not Allowed' }),
    };
  }

  let body = {};
  try {
    body = JSON.parse(event.body || '{}');
  } catch {
    body = {};
  }

  const now = Date.now();
  const ip = getClientIp(event.headers);
  const timestampKst = formatKst(new Date(now));
  const isPowerlink = Boolean(body.isPowerlink);
  const isTest = Boolean(body.isTest);
  const hasConverted = Boolean(body.hasConverted);
  const clientCount = Number(body.clientCount || 0);

  let serverCount = 0;
  if (isPowerlink && ip !== 'unknown' && !isTest) {
    pruneStore(now);
    const prev = (ipStore.get(ip) || []).filter((ts) => now - ts < WINDOW_MS);
    // Avoid counting rapid duplicate calls within 45 seconds from the same IP
    const lastTs = prev.length > 0 ? prev[prev.length - 1] : 0;
    if (now - lastTs > 45 * 1000) {
      prev.push(now);
    }
    ipStore.set(ip, prev);
    serverCount = prev.length;
  }

  const effectiveCount = isTest
    ? Math.max(clientCount, 3)
    : Math.max(clientCount, serverCount);

  const suspicious = isPowerlink && !hasConverted && effectiveCount >= 2;
  const warningLevel = !suspicious ? 0 : effectiveCount >= 3 ? 2 : 1;

  if (isPowerlink) {
    console.log(
      JSON.stringify({
        tag: 'CLICK_GUARD',
        siteName: body.siteName || '',
        ip,
        effectiveCount,
        clientCount,
        serverCount,
        suspicious,
        warningLevel,
        query: body.query || '',
        keyword: body.keyword || '',
        rank: body.rank || '',
        media: body.media || '',
        timestampKst,
      })
    );
  }

  return {
    statusCode: 200,
    headers: corsHeaders,
    body: JSON.stringify({
      ok: true,
      ip,
      serverCount,
      effectiveCount,
      suspicious,
      warningLevel,
      timestampKst,
    }),
  };
};

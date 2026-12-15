
const KNOWN = {
  "82.29.54.153":   ["🔴 已知高危攻击者", "Hosteons | CF API/Worker主力", "#已知攻击者 #高危"],
  "209.248.3.145":  ["🔴 已知高危攻击者", "Heptasky HK | SSH/SOCKS主力", "#已知攻击者 #高危"],
  "199.47.242.104": ["🔴 已知高危攻击者", "LeaseWeb NL | C2/拖库主力", "#已知攻击者 #高危"],
  "148.113.208.228":["🔴 已知高危攻击者", "OVH CA | 协同入侵IP", "#已知攻击者 #高危"],
  "51.222.31.235":  ["🔴 已知高危攻击者", "OVH CA | 协同入侵IP", "#已知攻击者 #高危"],
  "223.74.165.37":  ["🔴 已知高危攻击者", "中国移动 | 境内直连蜜罐", "#已知攻击者 #高危 #国内IP"],
  "103.163.159.19": ["🟠 已知高频规律攻击IP", "AS142126 缅甸 | 循环探测CF Worker", "#已知攻击者 #高频重复IP #疑似自动化"],
};
const HIT_COUNTS = new Map();

function esc(s) {
  return String(s || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

export default {
  async fetch(request, env, ctx) {
    const u = new URL(request.url);
    const ip = request.headers.get("cf-connecting-ip") || "unknown";
    const ua = request.headers.get("user-agent") || "-";
    const country = request.cf?.country || "-";
    const asn = request.cf?.asn || "-";
    const cnt = (HIT_COUNTS.get(ip) || 0) + 1;
    HIT_COUNTS.set(ip, cnt);

    const safeIp = ip.replace(/[^a-zA-Z0-9]/g, "_");
    let level, desc, tags;
    if (KNOWN[ip]) {
      [level, desc, tags] = KNOWN[ip];
    } else if (cnt >= 3) {
      level = "🟠 高频规律探测/疑似攻击者";
      desc = `单节点连续命中${cnt}次 (AS${asn} ${country})`;
      tags = "#高频重复IP #疑似攻击者";
    } else {
      level = "🟡 陌生IP探测";
      desc = `首次/偶发探测 (AS${asn} ${country})`;
      tags = "#新IP";
    }

    const now = new Date();
    const utc = now.toISOString().replace("T", " ").slice(0, 19) + " UTC";
    const cst = new Date(now.getTime() + 8 * 3600 * 1000).toISOString().replace("T", " ").slice(0, 19) + " CST";
    const msg = [
      `🕸️ <b>CF Worker蜜罐v2.1 | 命中拦截</b>`,
      `━━━━━━━━━━━━━━━`,
      `<b>威胁标注</b>: ${esc(level)} (${esc(desc)})`,
      `<b>来源IP</b>: <code>${esc(ip)}</code> | AS${esc(asn)} (${esc(country)})`,
      `<b>目标主机</b>: <code>${esc(u.host)}</code>`,
      `<b>请求</b>: <code>${esc(request.method)} ${esc(u.pathname + u.search).slice(0, 300)}</code>`,
      `<b>UA</b>: <code>${esc(ua).slice(0, 180)}</code>`,
      `<b>时间</b>: ${cst} (<code>${utc}</code>)`,
      ``,
      `#CF蜜罐 #边缘诱捕 ${tags} #IP_${safeIp}`
    ].join("\n");

    if (env.TG_BOT_TOKEN && env.TG_CHAT_ID) {
      ctx.waitUntil(fetch(`https://api.telegram.org/bot${env.TG_BOT_TOKEN}/sendMessage`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ chat_id: env.TG_CHAT_ID, text: msg, parse_mode: "HTML", disable_web_page_preview: true })
      }).catch(() => {}));
    }

    return new Response(JSON.stringify({ status: "ok", relayed: false, note: "edge-trap" }), {
      status: 200,
      headers: { "content-type": "application/json; charset=utf-8" }
    });
  }
};

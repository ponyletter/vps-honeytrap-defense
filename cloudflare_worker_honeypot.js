/**
 * Cloudflare Worker Defensive Honeypot (v2: Known Attacker Watchlist + HTML Bold + #Hashtags)
 * Secrets required in Cloudflare Worker Settings: TG_BOT_TOKEN, TG_CHAT_ID
 */
const KNOWN_ATTACKERS = {
  "82.29.54.153":    ["🔴 已确认主攻击者", "Hosteons SG | SSH+CF API盗用", "#已确认主攻击者 #高危"],
  "209.248.3.145":   ["🔴 高危历史入侵IP", "NL | 曾2715次root登录", "#已知攻击者 #高危"],
  "148.113.208.228": ["🔴 高危历史入侵IP", "OVH CA | 曾2239次root登录", "#已知攻击者 #高危"],
  "51.222.31.235":   ["🔴 高危历史入侵IP", "OVH EU | 曾1065次root登录", "#已知攻击者 #高危"],
  "199.47.242.104":  ["🟠 历史高频入侵IP", "NL | 曾601次root登录", "#已知攻击者 #历史入侵"],
};

const esc = (s) => String(s || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const cf = request.cf || {};
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    const ua = request.headers.get("User-Agent") || "";
    const nowUtc = new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC";
    const cstDate = new Date(Date.now() + 8 * 3600 * 1000);
    const nowCst = cstDate.toISOString().replace("T", " ").slice(0, 19) + " CST";

    const known = KNOWN_ATTACKERS[ip];
    const level = known ? known[0] : "⚪ 新来源IP";
    const desc = known ? known[1] : `${cf.country || "?"} / AS${cf.asn || "?"} ${cf.asOrganization || ""}`;
    const baseTags = known ? known[2] : "#新IP";
    const ipTag = "#IP_" + ip.replace(/[.:]/g, "_");

    let bodyPreview = "";
    if (!["GET", "HEAD"].includes(request.method)) {
      try { bodyPreview = (await request.text()).slice(0, 400); } catch (e) {}
    }

    const title = known ? "🚨 <b>CF Worker蜜罐 | 老攻击者回访！</b>" : "🐝 <b>CF Worker蜜罐 | 异常路由触发</b>";
    const lines = [
      title,
      "━━━━━━━━━━━━━━━",
      `<b>威胁标注</b>: ${esc(level)} (${esc(desc)})`,
      `<b>来源IP</b>: <code>${esc(ip)}</code>`,
      `<b>时间</b>: ${nowCst} (<code>${nowUtc}</code>)`,
      `<b>命中域名</b>: <code>${esc(url.hostname)}</code>`,
      `<b>请求</b>: <code>${esc(request.method)} ${esc(url.pathname + url.search)}</code>`,
      `<b>UA</b>: <code>${esc(ua.slice(0, 180))}</code>`,
    ];
    if (bodyPreview) lines.push(`<b>Body</b>:\n<pre>${esc(bodyPreview)}</pre>`);
    lines.push("", `#CF蜜罐 #Worker诱饵 ${baseTags} ${ipTag}`);

    if (env.TG_BOT_TOKEN && env.TG_CHAT_ID) {
      ctx.waitUntil(
        fetch(`https://api.telegram.org/bot${env.TG_BOT_TOKEN}/sendMessage`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            chat_id: env.TG_CHAT_ID,
            text: lines.join("\n").slice(0, 3950),
            parse_mode: "HTML",
            disable_web_page_preview: true,
          }),
        }).catch(() => {})
      );
    }

    if (url.pathname === "/proxy" || url.pathname === "/tcp" || url.pathname === "/raw") {
      return new Response(
        JSON.stringify({ status: "ok", relayed: false, note: "edge-trap", ts: Date.now() }),
        { status: 200, headers: { "content-type": "application/json; charset=utf-8" } }
      );
    }
    return new Response("ok", { status: 200, headers: { "content-type": "text/plain; charset=utf-8" } });
  },
};

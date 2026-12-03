// Chapter 14: one-use session challenges (issue, consume, replay, expiry) and offline epoch beacons.

import { el, html, chapterHeader, idea, takeaway, callout, widget, badge, codeRef, withTerms, dataTable, shortHex } from "../lib/ui.js";
import { t } from "../lib/i18n.js";
import { toHex } from "../lib/hash.js";
import * as L from "../lib/lattice.js";

const TTL = 300;

export default {
  async render(root) {
    root.append(
      ...chapterHeader(14, t("Sessions: stopping replay", "Phiên: chặn phát lại"),
        withTerms(t("A valid stego video could be copied and shown again. To stop that [[replay]], the verifier first issues a fresh random [[session challenge]]. The holder embeds a proof for that challenge, and the verifier accepts it once.",
          "Một video stego hợp lệ có thể bị sao chép và đưa ra lại. Để chặn kiểu [[replay|phát lại]] đó, người xác minh trước tiên cấp một [[session challenge|thử thách phiên]] ngẫu nhiên mới. Holder nhúng bằng chứng cho thử thách đó, và người xác minh chỉ chấp nhận nó một lần."))),
      idea(t("Idea in one sentence", "Ý chính trong một câu"), t("The verifier picks a random 32-byte number, the proof must include it, and the number is crossed off the list the moment it is used.",
        "Người xác minh chọn một số ngẫu nhiên 32 byte, bằng chứng phải chứa số đó, và số đó bị gạch khỏi danh sách ngay khi được dùng.")),
    );

    // ------------------------------------------- simulated store
    let clock = 0;
    const store = new Map(); // hex -> {issued, used}
    let video = null; // the session the "video" was made for
    const log = [];
    const out = el("div");
    const LIVE = t("live", "còn hiệu lực");
    const draw = () => {
      const rows = [...store.entries()].map(([hex, s]) => {
        const age = clock - s.issued;
        const state = s.used ? t("consumed", "đã dùng") : age > TTL ? t("expired", "hết hạn") : LIVE;
        return [el("span", { class: "mono" }, shortHex(hex, 6)), `${age} s`, state];
      });
      out.replaceChildren(
        html(`<p class="small">${t(`Clock: <b>${clock} s</b>. TTL ${TTL} s. Video made for:`, `Đồng hồ: <b>${clock} s</b>. TTL ${TTL} s. Video được làm cho:`)} <span class="mono">${video ? shortHex(video, 6) : t("none yet", "chưa có")}</span></p>`),
        rows.length ? dataTable([t("Challenge", "Thử thách"), t("Age", "Tuổi"), t("State", "Trạng thái")], rows, { hl: (r) => r[2] === LIVE }) : el("p", { class: "small muted" }, t("No challenges yet.", "Chưa có thử thách nào.")),
        el("div", {}, ...log.slice(-5).map(([ok, msg]) => el("div", { class: `callout ${ok ? "good" : "bad"}` }, msg))));
    };
    const say = (ok, msg) => { log.push([ok, msg]); draw(); };
    const issue = () => { const hex = toHex(L.randomBytes(32)); store.set(hex, { issued: clock, used: false }); say(true, t("Verifier issued a new challenge.", "Người xác minh đã cấp một thử thách mới.")); };
    const embed = () => {
      const live = [...store.entries()].reverse().find(([, s]) => !s.used && clock - s.issued <= TTL);
      if (!live) return say(false, t("Holder: no live challenge to embed. Ask the verifier first.", "Holder: không có thử thách còn hiệu lực để nhúng. Hãy xin người xác minh trước."));
      video = live[0]; say(true, t("Holder embedded a proof bound to the newest live challenge.", "Holder đã nhúng một bằng chứng gắn với thử thách còn hiệu lực mới nhất."));
    };
    const verify = () => {
      if (!video) return say(false, t("No video to verify.", "Không có video để xác minh."));
      const s = store.get(video);
      if (!s) return say(false, t("Rejected: unknown challenge (not issued by this verifier).", "Từ chối: thử thách lạ (không do người xác minh này cấp)."));
      if (s.used) return say(false, t("Rejected: challenge already consumed. This is a replay.", "Từ chối: thử thách đã được dùng. Đây là phát lại."));
      if (clock - s.issued > TTL) return say(false, t("Rejected: challenge expired.", "Từ chối: thử thách đã hết hạn."));
      s.used = true; say(true, t("Accepted, and the challenge is consumed in the same database transaction.", "Chấp nhận, và thử thách bị đánh dấu đã dùng trong cùng một giao dịch cơ sở dữ liệu."));
    };
    const btn = (label, fn, primary) => el("button", { class: `btn${primary ? " primary" : ""}`, type: "button", onclick: fn }, label);
    root.append(widget(el("span", {}, t("Session store ", "Kho phiên "), badge("model")),
      el("div", { class: "controls" },
        btn(t("1. Verifier: issue", "1. Người xác minh: cấp"), issue, true), btn(t("2. Holder: embed", "2. Holder: nhúng"), embed), btn(t("3. Verifier: verify", "3. Người xác minh: xác minh"), verify),
        btn(t("Wait 2 minutes", "Chờ 2 phút"), () => { clock += 120; draw(); }),
        btn(t("Reset", "Đặt lại"), () => { clock = 0; store.clear(); video = null; log.length = 0; draw(); })),
      out,
      el("p", { class: "small muted" }, t("Try: issue, embed, verify (accepted), verify again (replay). Or issue, embed, wait three times, verify (expired).",
        "Thử: cấp, nhúng, xác minh (chấp nhận), xác minh lần nữa (phát lại). Hoặc cấp, nhúng, chờ ba lần, xác minh (hết hạn)."))));
    draw();

    root.append(
      html(withTerms(t(`<h2>The real store</h2>
      <p><code>SessionChallengeStore</code> keeps challenges in SQLite. Verification first checks the challenge is live, then runs the proof check, then marks the challenge used in one atomic update. Two workers that verify the same video at once cannot both succeed. All workers of one verifier must share the same database file.</p>
      <p>The challenge is also bound to the verifier's pins, so a challenge issued for one relation cannot be spent on another.</p>
      <h2>When the verifier is offline: [[epoch beacon|epoch beacons]]</h2>
      <p>Sometimes the holder cannot talk to the verifier before recording. Then the issuer publishes one ML-DSA-signed random nonce per time window (an epoch). The holder embeds the current nonce; the verifier checks the signature and the window, and an <code>OfflineReplayLedger</code> remembers which videos it has already seen. This is weaker: anyone can reuse the same epoch nonce during its window, so it proves "made in this window", not "made for me now".</p>`,
      `<h2>Kho thật</h2>
      <p><code>SessionChallengeStore</code> lưu các thử thách trong SQLite. Khi xác minh, trước hết nó kiểm tra thử thách còn hiệu lực, rồi chạy kiểm tra bằng chứng, rồi đánh dấu thử thách đã dùng trong một lần cập nhật nguyên tử. Hai worker cùng lúc xác minh một video không thể cùng thành công. Mọi worker của một người xác minh phải dùng chung một file cơ sở dữ liệu.</p>
      <p>Thử thách còn được gắn với các giá trị pin của người xác minh, nên thử thách cấp cho relation này không dùng được cho relation khác.</p>
      <h2>Khi người xác minh ngoại tuyến: [[epoch beacon|epoch beacon]]</h2>
      <p>Đôi khi holder không liên lạc được với người xác minh trước khi quay. Khi đó issuer công bố một nonce ngẫu nhiên ký bằng ML-DSA cho mỗi khoảng thời gian (một epoch). Holder nhúng nonce hiện tại; người xác minh kiểm tra chữ ký và khoảng thời gian, và một <code>OfflineReplayLedger</code> nhớ những video nó đã thấy. Cách này yếu hơn: ai cũng có thể dùng lại cùng nonce của epoch trong khoảng thời gian đó, nên nó chứng minh "được làm trong khoảng này", không phải "được làm cho tôi ngay bây giờ".</p>`))),
      callout("warn", withTerms(t("Stateless mode (<code>expected_session</code> instead of a store) checks the challenge but does not record it, so it gives <b>no replay protection</b>. It exists for tests and one-shot checks, and must be switched on with <code>allow_replay=True</code>; without that flag the verifier raises <code>ValueError</code>.",
        "Chế độ không trạng thái (<code>expected_session</code> thay cho kho) kiểm tra thử thách nhưng không ghi lại, nên <b>không chống phát lại</b>. Chế độ này dành cho test và kiểm tra một lần, và phải bật bằng <code>allow_replay=True</code>; thiếu cờ đó thì người xác minh ném <code>ValueError</code>."))),
      codeRef([
        { file: "src/registry/zkp_sessions.py", line: 42, what: t("<code>SessionChallengeStore</code>: <code>issue</code> (line 119), <code>verify_and_consume</code> (line 207)", "<code>SessionChallengeStore</code>: <code>issue</code> (dòng 119), <code>verify_and_consume</code> (dòng 207)") },
        { file: "src/registry/zkp_session_http.py", what: t("small HTTP front end for issuing challenges", "front end HTTP nhỏ để cấp thử thách") },
        { file: "src/registry/epoch_challenges.py", line: 80, what: t("<code>EpochChallenge</code>; <code>OfflineReplayLedger</code> (line 192)", "<code>EpochChallenge</code>; <code>OfflineReplayLedger</code> (dòng 192)") },
        { file: "src/lattice_zk/video_pipeline.py", line: 332, what: t("<code>session_binding</code>: ties a challenge to the pins", "<code>session_binding</code>: gắn một thử thách với các pin") },
      ]),
      takeaway(t("A one-use 32-byte challenge, valid for 5 minutes and consumed atomically, makes every accepted video fresh. Offline epoch beacons are a weaker fallback.",
        "Một thử thách 32 byte dùng một lần, hiệu lực 5 phút và được đánh dấu đã dùng một cách nguyên tử, làm cho mọi video được chấp nhận đều mới. Epoch beacon ngoại tuyến là phương án dự phòng yếu hơn.")),
    );
  },
};

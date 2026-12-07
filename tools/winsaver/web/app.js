"use strict";
(() => {
  const T = {
    en: {
      setup_h: "Setup",
      cases_h: "Recovery cases",
      newdisk: "+ Recover a disk",
      why_busy: "Another step is running.",
      why_offline: "Not connected to FormatBack.",
      why_protect: "Requires protection.",
      why_target: "Requires a target.",
      why_no_target: "No target.",
      why_no_image: "No finished image.",
      offline_banner: "Connection to FormatBack lost. A running step continues. If this persists, restart FormatBack.",
      now_offline: "No connection. Restart FormatBack.",
      now_answer: "Waiting for your input.",
      now_find: "Connect the disk to recover now, with the PC running.",
      now_image: "Imaging. Keep the disk connected and the PC on. Closing this window does not stop the step.",
      now_recover: "Recovering files from the image. Closing this window does not stop the step.",
      now_running: "Running. Closing this window does not stop the step.",
      now_protect: "Turn on protection before connecting the disk to recover.",
      now_target: "Prepare a target drive.",
      now_continue: "{n} is not finished.",
      now_new: "Ready. Start with “Recover a disk”.",
      now_error: "Last step stopped: {m}",
      ph_find: "Find disk",
      ph_image: "Image",
      ph_recover: "Recover",
      step_of: "Step {i} of {n}",
      c_image: "Image",
      c_recover: "Recovery",
      c_results: "Results",
      c_continue: "Continue",
      c_waiting: "not started",
      c_started: "started",
      c_rerun: "Check again",
      why_running: "another step is running",
      t_source: "Find and check a disk",
      t_source_d: "Waits for a disk and reports its health. No image.",
      t_image: "Image only",
      t_image_d: "Image without recovering.",
      t_recover: "Recover from an image",
      t_recover_d: "Starts or resumes recovery of a finished image.",
      err_net: "Not connected to FormatBack.",
      err_folder: "Folder not found.",
      steps: "Steps",
      tools: "More tools",
      stop: "Stop",
      disks: "Disks",
      refresh: "Refresh",
      log: "Log",
      follow: "Follow",
      open_logs: "Open log folder",
      cancel: "Cancel",
      col_disk: "Disk",
      col_serial: "Serial",
      col_bus: "Bus",
      col_size: "Size",
      col_drives: "Drives",
      col_state: "State",
      col_role: "Role",
      admin: "Administrator",
      yes: "yes",
      no: "NO",
      protection: "Protection",
      on: "ON",
      off: "off",
      target: "Target",
      free: "free",
      none: "none",
      carving: "Carving",
      online: "online",
      offline: "offline",
      readonly: "read-only",
      r_system: "System",
      r_safe: "Yours",
      r_target: "Target",
      r_pool: "In target",
      r_source: "To recover",
      r_unknown: "Unknown",
      r_released: "Released",
      legend: "Disks to recover are only read. The system disk is never offered.",
      done: "Done",
      next: "Next",
      running: "Running",
      elapsed: "elapsed",
      res_ok: "Finished.",
      res_stopped: "Stopped",
      res_error: "Error",
      s1: "Protection",
      s1d: "New disks stay offline and read-only.",
      s1b: "Turn on",
      s2: "Target",
      s2d: "Drive for images and results. The selected disks are erased.",
      s2b: "Prepare",
      s3: "Disk to recover",
      s3d: "Identifies the disk and checks its health.",
      s3b: "Find disk",
      s4: "Image",
      s4d: "Sector-by-sector copy. Resumable.",
      s4b: "Start image",
      s4r: "Resume",
      s5: "Recover",
      s5d: "Rebuilds files with names, folders and dates. Resumable.",
      s5b: "Start recovery",
      s6: "Results",
      s6d: "Report and files are in each case's RECOVERED folder.",
      open_report: "Open report",
      open_folder: "Open folder",
      no_results: "No results.",
      t_selftest: "Self-test",
      t_selftest_d: "Runs the full chain on a temporary virtual disk.",
      t_unprotect: "Turn off protection",
      t_unprotect_d: "After all disks are done and disconnected.",
      t_restore: "Split target",
      t_restore_d: "Returns the target disks as separate, empty drives. Deletes the target's contents.",
      confirm_hint: "To confirm, type {w}",
      confirm_btn: "Confirm",
      choose_btn: "Next",
      none_ok: "OK",
      stage_sel: "Selection · no changes yet",
      stage_act: "Confirmation · makes changes",
      busy: "Another step is running.",
      demo: "DEMO",
      stop_q: "Stop the running step? It stops at a safe point and can be resumed.",
      erase_h: "Secure erase",
      erase_btn: "Erase a disk",
      erase_d: "Zero overwrite with full read-back and an erase report. Does not require a target. Each erase is confirmed with a disk-specific word.",
      tg_info: "{p} · {f} free · {m}",
      tg_was: "was {l}",
      split_btn: "Split target",
      split_d: "Returns the disks as separate, empty drives. Deletes the target's contents.",
      erase_reports: "Erase reports",
      es_open: "Report",
      es_listing: "Listing copy",
      es_make: "Create report",
      c_drops: "{n} disconnects",
      close: "Close",
      res_title: "Results: {n}",
      res_photos: "photos",
      res_video: "videos",
      res_audio: "audio files",
      res_docs: "documents",
      res_note: "Personal files, verified and deduplicated: {s}. {c} photos and videos from a phone or camera. Everything else is in the report and the folder.",
      res_years: "Photos and videos by year",
      res_sample: "Photo sample",
      res_empty: "No personal files found. See the report for everything recovered.",
      res_open_files: "Open files",
      res_none: "No results for this case.",
      t_quicklook: "Quick look",
      t_quicklook_d: "Reads about 1 % of a connected disk, read-only, and summarizes its contents. No image.",
      fin_1: "Review the report and the SELECTED folder.",
      fin_2: "Copy the files to a second drive; the target holds the only copy.",
      fin_3: "The source disk can be disconnected once its image is locked.",
      n_question: "FormatBack: input required",
      n_done: "FormatBack: step finished",
      n_stopped: "FormatBack: step stopped",
      es_cleared: "Cleared",
      es_purged: "Purged",
      es_partial: "Partial",
      es_failed: "Failed",
      es_incomplete: "Incomplete",
      release_btn: "Release a disk to Windows",
      release_d: "For an erased or fully imaged disk: brings it online with a drive letter. Erased disks are formatted.",
      t_erasetest: "Erase self-test",
      t_erasetest_d: "Erases a 64 MB virtual disk with the real code and verifies it.",
      ph_e_check: "Select",
      ph_e_write: "Write zeros",
      ph_e_verify: "Verify",
      now_erase: "Erasing. Keep the disk connected and the PC on. Resumable if stopped.",
    },
    tr: {
      setup_h: "Hazırlık",
      cases_h: "Kurtarma vakaları",
      newdisk: "+ Disk kurtar",
      why_busy: "Başka bir adım çalışıyor.",
      why_offline: "FormatBack'e bağlı değil.",
      why_protect: "Koruma gerekli.",
      why_target: "Hedef gerekli.",
      why_no_target: "Hedef yok.",
      why_no_image: "Bitmiş imaj yok.",
      offline_banner: "FormatBack bağlantısı koptu. Çalışan adım devam eder. Sürerse FormatBack'i yeniden başlat.",
      now_offline: "Bağlantı yok. FormatBack'i yeniden başlat.",
      now_answer: "Girdin bekleniyor.",
      now_find: "Kurtarılacak diski şimdi, PC açıkken bağla.",
      now_image: "İmaj alınıyor. Diski çıkarma, PC'yi kapatma. Pencereyi kapatmak adımı durdurmaz.",
      now_recover: "Dosyalar imajdan kurtarılıyor. Pencereyi kapatmak adımı durdurmaz.",
      now_running: "Çalışıyor. Pencereyi kapatmak adımı durdurmaz.",
      now_protect: "Kurtarılacak diski bağlamadan önce korumayı aç.",
      now_target: "Hedef sürücü hazırla.",
      now_continue: "{n} bitmedi.",
      now_new: "Hazır. “Disk kurtar” ile başla.",
      now_error: "Son adım durdu: {m}",
      ph_find: "Diski bul",
      ph_image: "İmaj",
      ph_recover: "Kurtarma",
      step_of: "Adım {i} / {n}",
      c_image: "İmaj",
      c_recover: "Kurtarma",
      c_results: "Sonuçlar",
      c_continue: "Devam et",
      c_waiting: "başlamadı",
      c_started: "başladı",
      c_rerun: "Yeniden kontrol et",
      why_running: "başka bir adım çalışıyor",
      t_source: "Diski bul ve kontrol et",
      t_source_d: "Disk bekler ve sağlığını bildirir. İmaj almaz.",
      t_image: "Sadece imaj",
      t_image_d: "Kurtarma yapmadan imaj alır.",
      t_recover: "İmajdan kurtar",
      t_recover_d: "Bitmiş bir imajın kurtarmasını başlatır ya da sürdürür.",
      err_net: "FormatBack'e bağlı değil.",
      err_folder: "Klasör bulunamadı.",
      steps: "Adımlar",
      tools: "Diğer araçlar",
      stop: "Durdur",
      disks: "Diskler",
      refresh: "Yenile",
      log: "Kayıt",
      follow: "Takip et",
      open_logs: "Kayıt klasörü",
      cancel: "Vazgeç",
      col_disk: "Disk",
      col_serial: "Seri no",
      col_bus: "Bağlantı",
      col_size: "Boyut",
      col_drives: "Sürücüler",
      col_state: "Durum",
      col_role: "Rol",
      admin: "Yönetici",
      yes: "evet",
      no: "HAYIR",
      protection: "Koruma",
      on: "AÇIK",
      off: "kapalı",
      target: "Hedef",
      free: "boş",
      none: "yok",
      carving: "Kazıma",
      online: "çevrimiçi",
      offline: "çevrimdışı",
      readonly: "salt-okunur",
      r_system: "Sistem",
      r_safe: "Senin",
      r_target: "Hedef",
      r_pool: "Hedefte",
      r_source: "Kurtarılacak",
      r_unknown: "Bilinmiyor",
      r_released: "Geri verildi",
      legend: "Kurtarılacak diskler sadece okunur. Sistem diski hiçbir işlemde sunulmaz.",
      done: "Tamam",
      next: "Sıradaki",
      running: "Çalışıyor",
      elapsed: "geçen",
      res_ok: "Bitti.",
      res_stopped: "Durdu",
      res_error: "Hata",
      s1: "Koruma",
      s1d: "Yeni diskler çevrimdışı ve salt-okunur kalır.",
      s1b: "Aç",
      s2: "Hedef",
      s2d: "İmaj ve sonuçlar için sürücü. Seçilen diskler silinir.",
      s2b: "Hazırla",
      s3: "Kurtarılacak disk",
      s3d: "Diski tanır ve sağlığını kontrol eder.",
      s3b: "Diski bul",
      s4: "İmaj",
      s4d: "Sektör sektör kopya. Sürdürülebilir.",
      s4b: "İmajı başlat",
      s4r: "Sürdür",
      s5: "Kurtar",
      s5d: "Dosyaları adları, klasörleri ve tarihleriyle yeniden kurar. Sürdürülebilir.",
      s5b: "Kurtarmayı başlat",
      s6: "Sonuçlar",
      s6d: "Rapor ve dosyalar her vakanın RECOVERED klasöründe.",
      open_report: "Raporu aç",
      open_folder: "Klasörü aç",
      no_results: "Sonuç yok.",
      t_selftest: "Kendi kendine test",
      t_selftest_d: "Bütün zinciri geçici bir sanal diskte çalıştırır.",
      t_unprotect: "Korumayı kapat",
      t_unprotect_d: "Bütün diskler bitip çıkarıldıktan sonra.",
      t_restore: "Hedefi böl",
      t_restore_d: "Hedef diskleri ayrı, boş sürücüler olarak geri verir. Hedefin içeriği silinir.",
      confirm_hint: "Onaylamak için yaz: {w}",
      confirm_btn: "Onayla",
      choose_btn: "İleri",
      none_ok: "Tamam",
      stage_sel: "Seçim · henüz değişiklik yok",
      stage_act: "Onay · değişiklik yapar",
      busy: "Başka bir adım çalışıyor.",
      demo: "DEMO",
      stop_q: "Çalışan adım durdurulsun mu? Güvenli bir noktada durur ve sürdürülebilir.",
      erase_h: "Güvenli silme",
      erase_btn: "Disk sil",
      erase_d: "Sıfırla üzerine yazma, tam geri okuma ve silme raporu. Hedef gerektirmez. Her silme diske özel bir kelimeyle onaylanır.",
      tg_info: "{p} · boş {f} · {m}",
      tg_was: "eskiden {l}",
      split_btn: "Hedefi böl",
      split_d: "Diskleri ayrı, boş sürücüler olarak geri verir. Hedefin içeriği silinir.",
      erase_reports: "Silme raporları",
      es_open: "Rapor",
      es_listing: "İlan kopyası",
      es_make: "Rapor oluştur",
      c_drops: "{n} bağlantı kopması",
      close: "Kapat",
      res_title: "Sonuçlar: {n}",
      res_photos: "fotoğraf",
      res_video: "video",
      res_audio: "ses dosyası",
      res_docs: "belge",
      res_note: "Kişisel dosyalar, doğrulanmış ve tekilleştirilmiş: {s}. {c} fotoğraf ve video telefon ya da kameradan. Geri kalanı rapor ve klasörde.",
      res_years: "Yıllara göre fotoğraf ve video",
      res_sample: "Fotoğraf örneği",
      res_empty: "Kişisel dosya bulunamadı. Kurtarılan her şey raporda.",
      res_open_files: "Dosyaları aç",
      res_none: "Bu vaka için sonuç yok.",
      t_quicklook: "Hızlı bakış",
      t_quicklook_d: "Bağlı bir diskin yaklaşık %1'ini salt-okunur okur ve içeriğini özetler. İmaj almaz.",
      fin_1: "Raporu ve SELECTED klasörünü incele.",
      fin_2: "Dosyaları ikinci bir sürücüye kopyala; hedefteki tek kopyadır.",
      fin_3: "İmajı kilitlenen kaynak disk çıkarılabilir.",
      n_question: "FormatBack: girdi gerekli",
      n_done: "FormatBack: adım bitti",
      n_stopped: "FormatBack: adım durdu",
      es_cleared: "Temizlendi",
      es_purged: "Arındırıldı",
      es_partial: "Kısmi",
      es_failed: "Başarısız",
      es_incomplete: "Tamamlanmadı",
      release_btn: "Diski Windows'a geri ver",
      release_d: "Silinmiş ya da imajı bitmiş disk için: sürücü harfiyle çevrimiçi yapar. Silinmiş disk biçimlendirilir.",
      t_erasetest: "Silme testi",
      t_erasetest_d: "64 MB'lık sanal bir diski gerçek kodla siler ve doğrular.",
      ph_e_check: "Seçim",
      ph_e_write: "Sıfır yazma",
      ph_e_verify: "Doğrulama",
      now_erase: "Siliniyor. Diski çıkarma, PC'yi kapatma. Durdurulursa sürdürülebilir.",
    },
  };

  const $ = (id) => document.getElementById(id);
  const meta = document.querySelector('meta[name="ds-token"]');
  const token = (meta && meta.content) || new URLSearchParams(location.search).get("t") || "";
  if (location.search.includes("t=")) history.replaceState(null, "", "/");   // keep the secret out of the address bar
  let S = null, L = "en", logSeq = 0, qShown = null, memo = {}, pending = false, fails = 0, offline = false;
  const t = (k) => (T[L] && T[L][k]) || T.en[k] || k;

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }
  function hs(n) {
    if (n === null || n === undefined) return "?";
    let v = Number(n); const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0;
    while (v >= 1000 && i < u.length - 1) { v /= 1000; i++; }
    return (i ? v.toFixed(v < 10 ? 2 : 1) : v) + " " + u[i];
  }
  async function api(path, body) {
    const opt = body === undefined ? { headers: { "X-Token": token, "X-DS-Window": "1" } }
      : { method: "POST", headers: { "Content-Type": "application/json", "X-Token": token, "X-DS-Window": "1" }, body: JSON.stringify(body) };
    const r = await fetch(path + (body === undefined && path.includes("?") ? "&" : body === undefined ? "?" : "") +
      (body === undefined ? "t=" + encodeURIComponent(token) : ""), opt);
    if (!r.ok) throw new Error(r.status);
    return r.json();
  }
  function toast(msg) {
    const x = $("toast"); x.textContent = msg; x.hidden = false;
    clearTimeout(toast._t); toast._t = setTimeout(() => (x.hidden = true), 3500);
  }

  // ---------------------------------------------------------------- static texts
  function applyStatic() {
    document.documentElement.lang = L;
    document.querySelectorAll("[data-i]").forEach((e) => (e.textContent = t(e.dataset.i)));
    $("lang-en").classList.toggle("on", L === "en");
    $("lang-tr").classList.toggle("on", L === "tr");
    $("legend").textContent = t("legend");
  }

  // ---------------------------------------------------------------- header chips
  function chip(dotCls, label, value) {
    const c = el("span", "chip");
    c.append(el("span", "dot " + dotCls), document.createTextNode(label + " "), el("b", "", value));
    return c;
  }
  function renderVersion() {
    const v = $("ver");
    v.textContent = "v" + S.version;
    v.title = `FormatBack ${S.version} · ${S.released || ""} · build ${S.code || ""}`;
  }
  function renderChips() {
    const c = $("chips"); c.replaceChildren();
    if (S.demo) c.append(chip("warn", "", t("demo")));
    c.append(chip(S.admin ? "ok" : "bad", t("admin"), S.admin ? t("yes") : t("no")));
    c.append(chip(S.protect ? "ok" : "warn", t("protection"), S.protect ? t("on") : t("off")));
    c.append(chip(S.target ? "ok" : "", t("target"),
      S.target ? `${S.target.path.slice(0, 2)} · ${hs(S.target.free)} ${t("free")}` : t("none")));
    c.append(chip(S.photorec ? "ok" : "warn", t("carving"), S.photorec ? "PhotoRec" : t("no")));
  }

  // ---------------------------------------------------------------- steps
  const busy = () => !!(S && S.task && S.task.running);
  const blocked = () => offline || pending || busy();
  function whyBlocked() { return offline ? t("why_offline") : busy() ? t("why_busy") : ""; }
  function runBtn(label, action, primary, arg, why) {
    const b = el("button", "btn" + (primary ? " primary" : ""), label);
    b.dataset.act = action + (arg ? ":" + arg : "");
    const reason = whyBlocked() || why || "";
    b.disabled = blocked() || !!why;
    if (reason) b.title = reason;
    b.addEventListener("click", () => run(action, arg));
    const wrap = el("div", "btnwrap"); wrap.append(b);
    if (reason && !pending) wrap.append(el("div", "why", reason));
    return wrap;
  }
  async function run(action, arg) {
    if (blocked()) return toast(whyBlocked() || t("busy"));
    pending = true; rerender();
    try {
      const r = await api("/api/run", { action, arg });
      if (!r.ok) toast(r.error || "error");
    } catch (e) { toast(t("err_net")); }
    await poll();
    pending = false; rerender();
  }
  async function openWhat(body) {
    try { const r = await api("/api/open", body); if (!r.ok) toast(t("err_folder")); }
    catch (e) { toast(t("err_net")); }
  }
  function renderSteps() {
    const s = S.steps, list = $("steps"); list.replaceChildren();
    const nextKey = !s.protect ? "protect" : !s.target ? "target" : "";
    const defs = [
      ["protect", "s1", "s1d", () => [runBtn(t("s1b"), "protect", nextKey === "protect")]],
      ["target", "s2", "s2d", () => [runBtn(t("s2b"), "target", nextKey === "target")]],
    ];
    defs.forEach(([key, title, desc, btns], i) => {
      const done = !!s[key], isNext = key === nextKey;
      const li = el("li", "step" + (done ? " done compact" : "") + (isNext ? " next" : ""));
      li.dataset.step = key;
      li.append(el("div", "hexnum", done ? "✓" : String(i + 1)));
      const body = el("div");
      const h = el("div", "steptitle", t(title));
      if (done) h.append(el("span", "badge done", t("done")));
      else if (isNext) h.append(el("span", "badge next", t("next")));
      body.append(h);
      if (!done) {
        body.append(el("div", "stepdesc", t(desc)));
        const b = el("div", "stepbtns"); b.append(...btns()); body.append(b);
      } else if (key === "target" && S.target) {
        const m = (S.target.members || []).map((x) => (x.name || x.serial) +
          (x.letters && x.letters.length ? " (" + t("tg_was").replace("{l}", x.letters.map((l) => l + ":").join(", ")) + ")" : "")).join(", ");
        body.append(el("div", "stepdesc tginfo", t("tg_info").replace("{p}", S.target.path.slice(0, 2))
          .replace("{f}", S.target.free != null ? hs(S.target.free) : "?").replace("{m}", m || "?")));
        if (S.target.split) {
          const b = el("div", "stepbtns"); b.append(runBtn(t("split_btn"), "restore", false, null, ""));
          b.append(el("div", "toolhint", t("split_d"))); body.append(b);
        }
      }
      li.append(body); list.append(li);
    });

    // the wizard button
    const nb = $("newdisk"), why = !s.protect ? t("why_protect") : !s.target ? t("why_target") : "";
    const reason = whyBlocked() || why;
    nb.textContent = t("newdisk");
    nb.disabled = blocked() || !!why;
    nb.title = reason;
    nb.classList.toggle("glow", !reason && !(S.cases || []).some((c) => !c.report));
    $("newdisk-why").hidden = !reason || pending;
    $("newdisk-why").textContent = reason;

    renderCases();

    const eb = $("erasebox"); eb.replaceChildren();
    const rep = el("button", "btn ghost small", t("erase_reports"));
    rep.addEventListener("click", () => openWhat({ what: "erase" }));
    eb.append(runBtn(t("erase_btn"), "erase", false, null, !s.protect ? t("why_protect") : ""),
      el("div", "toolhint", t("erase_d")), rep,
      runBtn(t("release_btn"), "release", false, null, ""), el("div", "toolhint", t("release_d")));
    const ers = el("div", "erases");
    const openErase = (n) => window.open(`/erase/${encodeURIComponent(n)}?t=${encodeURIComponent(token)}`, "_blank");
    (s.erases || []).forEach((x) => {
      const row = el("div", "eraserow");
      const st = (x.status || "").toLowerCase();
      row.append(el("span", "erst " + st, t("es_" + st)), el("span", "mono", x.serial || "?"),
        el("span", "dim", [x.size ? hs(x.size) : "", (x.finished || x.started || "").slice(0, 10)].filter(Boolean).join(" · ")));
      const btns = el("div", "erbtns");
      if (x.report) { const b = el("button", "btn small", t("es_open")); b.dataset.act = "eraseopen:" + x.key; b.addEventListener("click", () => openErase(x.report)); btns.append(b); }
      if (x.listing) { const b = el("button", "btn small", t("es_listing")); b.dataset.act = "eraselisting:" + x.key; b.addEventListener("click", () => openErase(x.listing)); btns.append(b); }
      if (x.finished && !x.report) btns.append(runBtn(t("es_make"), "erasereport", false, x.key, ""));
      row.append(btns);
      ers.append(row);
    });
    if ((s.erases || []).length) eb.append(ers);

    const tools = $("tools"); tools.replaceChildren();
    const noImg = !(S.cases || []).some((c) => c.image_done) ? t("why_no_image") : "";
    [["quicklook", "t_quicklook", "t_quicklook_d", !s.protect ? t("why_protect") : ""],
     ["source", "t_source", "t_source_d", !s.protect ? t("why_protect") : ""],
     ["image", "t_image", "t_image_d", !s.target ? t("why_target") : !s.protect ? t("why_protect") : ""],
     ["recover", "t_recover", "t_recover_d", noImg],
     ["selftest", "t_selftest", "t_selftest_d", !s.target ? t("why_target") : ""],
     ["erasetest", "t_erasetest", "t_erasetest_d", ""],
     ["unprotect", "t_unprotect", "t_unprotect_d", ""],
     ["restore", "t_restore", "t_restore_d", !s.target ? t("why_no_target") : ""]].forEach(([a, l, d, w]) => {
      tools.append(runBtn(t(l), a, false, null, w), el("div", "toolhint", t(d)));
    });
  }
  function renderCases() {
    const box = $("cases"); box.replaceChildren();
    const k = S.task;
    (S.cases || []).forEach((c) => {
      const mine = k && k.running && (k.arg === c.name || (k.action === "newdisk"));
      const card = el("div", "case" + (c.report ? " finished" : ""));
      card.dataset.case = c.name;
      const head = el("div", "casehead");
      head.append(el("b", "", c.name), el("span", "casemeta", [c.serial, c.size ? hs(c.size) : ""].filter(Boolean).join(" · ")));
      card.append(head);
      const pills = el("div", "pills");
      const pill = (label, state, extra) => {
        const p = el("span", "pill " + state, (state === "done" ? "✓ " : "") + label + (extra ? " " + extra : ""));
        pills.append(p);
      };
      pill(t("c_image"), c.image_done ? "done" : (c.image_pct !== null && c.image_pct !== undefined) ? "part" : "todo",
        c.image_done ? "" : (c.image_pct !== null && c.image_pct !== undefined) ? `${Math.floor(c.image_pct)}%` : "");
      pill(t("c_recover"), c.report ? "done" : c.recovering ? "part" : "todo", c.report ? "" : c.recovering ? t("c_started") : "");
      if (c.drops) pill(t("c_drops").replace("{n}", c.drops), c.drops >= 3 ? "part" : "todo");
      card.append(pills);
      const btns = el("div", "stepbtns");
      if (c.report) {
        const a = el("button", "btn primary small", t("open_report"));
        a.dataset.act = "report:" + c.name;
        a.addEventListener("click", () => window.open(`/report/${encodeURIComponent(c.name)}/?t=${encodeURIComponent(token)}`, "_blank"));
        const f = el("button", "btn ghost small", t("open_folder"));
        f.dataset.act = "folder:" + c.name;
        f.addEventListener("click", () => openWhat({ what: "case", name: c.name }));
        // the image stays: checks, video repair and the report run again with the installed version
        const rs = el("button", "btn small", t("c_results"));
        rs.dataset.act = "results:" + c.name;
        rs.addEventListener("click", () => showResults(c.name));
        btns.append(rs, a, f, runBtn(t("c_rerun"), "continue", false, c.name, k && k.running ? t("why_running") : ""));
      } else if (!mine) {
        btns.append(runBtn(t("c_continue"), "continue", true, c.name, !S.steps.protect && !c.image_done ? t("why_protect") : ""));
      }
      card.append(btns);
      if (c.report) {
        const fin = el("ul", "finish");
        ["fin_1", "fin_2", "fin_3"].forEach((k2) => fin.append(el("li", "", t(k2))));
        card.append(fin);
      }
      box.append(card);
    });
  }

  // ---------------------------------------------------------------- task
  function fmtDur(sec) {
    sec = Math.max(0, Math.floor(sec)); const h = Math.floor(sec / 3600), m = Math.floor(sec / 60) % 60, s = sec % 60;
    return (h ? h + "h " : "") + (h || m ? m + "m " : "") + s + "s";
  }
  function renderTask() {
    const k = S.task, card = $("taskcard");
    if (!k) { card.hidden = true; return; }
    card.hidden = false;
    const title = $("tasktitle"); title.replaceChildren();
    if (k.running) title.append(el("span", "spin"));
    title.append(document.createTextNode(k.title));
    const end = k.running ? Date.now() / 1000 : (k.ended || k.started);
    $("taskmeta").textContent = (k.running ? t("running") + " · " : "") + fmtDur(end - k.started) + " " + t("elapsed");
    const ph = $("phases"), names = { newdisk: ["ph_find", "ph_image", "ph_recover"], continue: ["ph_image", "ph_recover"],
      erase: ["ph_e_check", "ph_e_write", "ph_e_verify"] }[k.action];
    ph.hidden = !names;
    if (names) {
      const cur = !k.running && k.result === "ok" ? names.length + 1 : k.phase ? k.phase.i : 0;
      ph.replaceChildren(...names.map((n, i) => el("li", i + 1 < cur ? "done" : i + 1 === cur ? (k.running ? "cur" : "cur stopped") : "", (i + 1 < cur ? "✓ " : "") + t(n))));
      if (k.phase) $("taskmeta").textContent = t("step_of").replace("{i}", k.phase.i).replace("{n}", k.phase.n) + " · " + $("taskmeta").textContent;
    }
    $("stopbtn").hidden = !k.running;
    const fill = $("barfill"), p = S.progress;
    if (k.running) {
      const f = p && typeof p.fraction === "number" ? p.fraction : null;
      fill.classList.toggle("indeterminate", f === null);
      fill.style.width = f === null ? "" : (Math.max(0, Math.min(1, f)) * 100).toFixed(2) + "%";
      $("bartext").textContent = (p && p.text) || "";
    } else {
      fill.classList.remove("indeterminate");
      fill.style.width = k.result === "ok" ? "100%" : fill.style.width;
      $("bartext").textContent = "";
    }
    const res = $("result");
    if (!k.running && k.result) {
      res.hidden = false;
      res.className = "result " + k.result;
      res.textContent = k.result === "ok" ? t("res_ok") : `${t(k.result === "stopped" ? "res_stopped" : "res_error")}: ${k.message || ""}`;
    } else res.hidden = true;
  }

  // ---------------------------------------------------------------- disks
  function renderDisks() {
    const tb = $("disks"); tb.replaceChildren();
    (S.disks || []).forEach((d) => {
      const tr = el("tr", d.roles.map((r) => "r-" + r).join(" "));
      tr.append(el("td", "", d.number), el("td", "", d.name), el("td", "mono", d.serial || "–"),
        el("td", "", d.bus), el("td", "num", hs(d.size)));
      const drv = (d.vols || []).map((v) => (v.letter ? v.letter + ": " : "") + (v.label || "")).join("  ·  ");
      tr.append(el("td", "", drv || "–"));
      const stt = el("td", "state" + (d.offline ? " off" : ""), (d.offline ? t("offline") : t("online")) + (d.readonly ? " · " + t("readonly") : ""));
      tr.append(stt);
      const rc = el("td");
      d.roles.forEach((r) => rc.append(el("span", "role " + r, t("r_" + r))));
      tr.append(rc);
      tb.append(tr);
    });
  }

  // ---------------------------------------------------------------- log
  async function pollLog() {
    try {
      const r = await api(`/api/log?since=${logSeq}`);
      if (!r.lines.length) return;
      const box = $("log");
      r.lines.forEach((x) => {
        logSeq = Math.max(logSeq, x.i);
        const ln = el("div", "ln k-" + x.kind);
        ln.append(el("span", "t", x.t), el("span", "x", x.text));
        box.append(ln);
      });
      while (box.childElementCount > 4000) box.firstChild.remove();
      if ($("follow").checked) box.scrollTop = box.scrollHeight;
    } catch (e) { /* server busy */ }
  }

  // ---------------------------------------------------------------- questions
  function showQuestion(q) {
    if (qShown === q.id) return;
    qShown = q.id;
    const m = $("modal"), dlg = m.querySelector(".dialog"), body = $("qbody"), ok = $("qok");
    dlg.classList.toggle("danger", !!q.danger);
    $("qtitle").textContent = q.title || "";
    $("qtext").textContent = q.text || "";
    const stage = $("qstage");
    stage.className = "qstage " + (q.kind === "confirm" ? (q.danger ? "act danger" : "act") : "sel");
    stage.textContent = q.kind === "confirm" ? t("stage_act") : q.kind === "choose" ? t("stage_sel") : "";
    stage.hidden = q.kind === "text";
    body.replaceChildren();
    if (q.rows && q.rows.length) {
      const tb = el("table", "review");
      q.rows.forEach(([k, v]) => { const tr = el("tr"); tr.append(el("th", "", k), el("td", "", v)); tb.append(tr); });
      body.append(tb);
    }
    ok.className = "btn primary" + (q.danger ? " danger" : "");
    let get = () => null;
    if (q.kind === "confirm") {
      const inp = el("input", "word"); inp.autocomplete = "off"; inp.spellcheck = false; inp.placeholder = q.word;
      const lab = el("label", "wordlab", t("confirm_hint").replace("{w}", ""));
      lab.append(el("code", "", q.word));
      body.append(lab, inp);
      ok.textContent = q.action || t("confirm_btn"); ok.disabled = true;
      inp.addEventListener("input", () => (ok.disabled = inp.value.trim() !== q.word));
      inp.addEventListener("keydown", (e) => { if (e.key === "Enter" && !ok.disabled) ok.click(); });
      get = () => inp.value.trim();
      setTimeout(() => inp.focus(), 50);
    } else if (q.kind === "choose") {
      const box = el("div", "opts"), type = q.multi ? "checkbox" : "radio";
      const add = (value, label, cls) => {
        const lab = el("label", "opt" + (cls ? " " + cls : "")); const i = el("input");
        i.type = type; i.name = "qopt"; i.value = value; i.checked = !q.multi && q.default != null && value === q.default;
        lab.append(i, el("span", "", label)); box.append(lab);
        i.addEventListener("change", () => upd());
      };
      (q.options || []).forEach((o) => add(o.value, o.label));
      if (q.none_label) add("__none__", q.none_label, "none");
      body.append(box);
      ok.textContent = t("choose_btn");
      const sel = () => [...box.querySelectorAll("input:checked")].map((i) => i.value);
      const upd = () => (ok.disabled = sel().length === 0);
      upd();
      get = () => { const v = sel(); return v.includes("__none__") ? [] : v; };
    } else {
      const inp = el("input", "word"); inp.value = q.default || ""; inp.spellcheck = false;
      body.append(inp); ok.textContent = t("choose_btn"); ok.disabled = false;
      get = () => inp.value;
      setTimeout(() => { inp.focus(); inp.select(); }, 50);
    }
    const send = async (value) => {
      ok.disabled = true; $("qcancel").disabled = true;
      try { await api("/api/answer", { id: q.id, value }); hideQuestion(); }
      catch (e) { toast(t("err_net")); ok.disabled = false; }
      finally { $("qcancel").disabled = false; }
      poll();
    };
    ok.onclick = () => send(get());
    $("qcancel").onclick = () => send(null);
    m.hidden = false;
  }
  function hideQuestion() { $("modal").hidden = true; qShown = null; }

  // ---------------------------------------------------------------- what to do now
  function renderNow() {
    const n = $("now"), k = S && S.task;
    let msg, cls = "";
    const ph = k && k.running && k.phase ? k.phase.label : "";
    if (offline) { msg = t("now_offline"); cls = "bad"; }
    else if (S.question) { msg = t("now_answer"); cls = "warn"; }
    else if (k && k.running) {
      const i = k.phase ? k.phase.i : 0;
      const kind = k.action === "newdisk" ? ["", "find", "image", "recover"][i]
        : k.action === "continue" ? ["", "image", "recover"][i]
        : k.action === "source" ? "find" : k.action === "image" ? "image" : k.action === "recover" ? "recover"
        : k.action === "erase" ? "erase" : "";
      msg = kind ? t("now_" + kind) : t("now_running"); cls = "run";
      void ph;
    } else if (!S.steps.protect) msg = t("now_protect");
    else if (!S.steps.target) msg = t("now_target");
    else if (k && k.result === "error") { msg = t("now_error").replace("{m}", k.message || ""); cls = "bad"; }
    else {
      const open = (S.cases || []).find((c) => !c.report);
      msg = open ? t("now_continue").replace("{n}", open.name) : t("now_new");
    }
    n.className = "now " + cls; n.textContent = msg;
    document.title = (S.question ? "(!) " : k && k.running ? "… " : "") + "FormatBack";
  }
  function setOffline(v) {
    if (offline === v) return;
    offline = v;
    $("offline").hidden = !v; $("offline").textContent = t("offline_banner");
    rerender();
  }
  function rerender() { memo = {}; if (S) draw(); }

  // ---------------------------------------------------------------- main loop
  // a Windows notification when a long step ends or asks something while the window is in the background
  let notifQ = null, notifTask = null;
  document.addEventListener("click", () => {
    if (window.Notification && Notification.permission === "default") Notification.requestPermission();
  }, { once: true });
  function notify(title, body) {
    if (!window.Notification || Notification.permission !== "granted" || document.hasFocus()) return;
    try { new Notification(title, { body, icon: "/static/favicon.png", tag: "formatback" }); } catch (e) { /* not supported */ }
  }
  function watchForNotes() {
    const q = S.question, k = S.task;
    if (q && q.id !== notifQ) { notifQ = q.id; notify(t("n_question"), q.title || ""); }
    const key = k ? `${k.started}:${k.running}` : null;
    if (notifTask && key && notifTask.startsWith(`${k.started}:true`) && !k.running) {
      notify(k.result === "ok" ? t("n_done") : t("n_stopped"), k.title || "");
    }
    notifTask = key;
  }
  async function poll() {
    try {
      S = await api("/api/state");
      fails = 0; setOffline(false);
    } catch (e) {
      if (++fails >= 3) setOffline(true);
      return;
    }
    watchForNotes();
    if (S.lang !== L) { L = S.lang; applyStatic(); memo = {}; }
    draw();
  }
  function draw() {
    const once = (k, v, fn) => { const j = JSON.stringify(v); if (memo[k] !== j) { memo[k] = j; fn(); } };
    const tk = S.task ? [S.task.action, S.task.arg, S.task.running] : null;
    once("ver", [S.version, S.code], renderVersion);
    once("chips", [S.demo, S.admin, S.protect, S.target && S.target.path, S.target && Math.round((S.target.free || 0) / 1e8), S.photorec], renderChips);
    once("steps", [S.steps, S.cases, tk, pending, offline], renderSteps);
    once("disks", S.disks, renderDisks);
    renderTask();
    renderNow();
    if (S.question) showQuestion(S.question); else if (qShown) hideQuestion();
  }

  const safe = (fn) => async () => { try { await fn(); } catch (e) { toast(t("err_net")); } };
  document.querySelectorAll(".lang button").forEach((b) => b.addEventListener("click", safe(async () => {
    await api("/api/lang", { lang: b.dataset.lang }); await poll();
  })));
  $("refreshbtn").addEventListener("click", safe(async () => {
    const b = $("refreshbtn"); b.disabled = true;
    try { await api("/api/refresh", {}); await new Promise((r) => setTimeout(r, 1500)); await poll(); } finally { b.disabled = false; }
  }));
  $("logsbtn").addEventListener("click", () => openWhat({ what: "logs" }));
  $("newdisk").addEventListener("click", () => run("newdisk"));
  // ---------------------------------------------------------------- results of one disk
  async function showResults(name) {
    let r;
    try { r = await api(`/api/results?case=${encodeURIComponent(name)}`); } catch (e) { return toast(t("res_none")); }
    const m = $("resmodal"), body = $("resbody");
    $("restitle").textContent = t("res_title").replace("{n}", name);
    body.replaceChildren();
    const tiles = el("div", "tiles");
    [["photos", "res_photos"], ["video", "res_video"], ["audio", "res_audio"], ["documents", "res_docs"]].forEach(([k2, l]) => {
      const x = el("div", "tile"); x.append(el("b", "", (r.kinds[k2] || 0).toLocaleString()), el("span", "", t(l))); tiles.append(x);
    });
    body.append(tiles);
    body.append(el("p", "resnote", t("res_note").replace("{c}", (r.camera || 0).toLocaleString()).replace("{s}", hs(r.size))));
    const ys = Object.entries(r.years || {});
    if (ys.length) {
      const max = Math.max(...ys.map(([, v]) => v.photos + v.video));
      const ch = el("div", "years");
      ys.forEach(([y, v]) => {
        const col = el("div", "ycol"); col.title = `${y}: ${v.photos} ${t("res_photos")}, ${v.video} ${t("res_video")}`;
        const bar = el("div", "ybar"); bar.style.height = Math.max(3, Math.round(90 * (v.photos + v.video) / max)) + "px";
        col.append(el("span", "ynum", String(v.photos + v.video)), bar, el("span", "ylab", y));
        ch.append(col);
      });
      body.append(el("h4", "", t("res_years")), ch);
    }
    if ((r.photos || []).length) {
      const g = el("div", "thumbs");
      r.photos.forEach((p) => {
        const url = `/report/${encodeURIComponent(name)}/${p.split("/").map(encodeURIComponent).join("/")}?t=${encodeURIComponent(token)}`;
        const a = el("a", "thumb"); a.href = url; a.target = "_blank"; a.title = p.split("/").pop();
        const img = el("img"); img.loading = "lazy"; img.alt = p.split("/").pop(); img.src = url;
        a.append(img); g.append(a);
      });
      body.append(el("h4", "", t("res_sample")), g);
    } else if (!(r.kinds.photos || r.kinds.video || r.kinds.audio || r.kinds.documents)) {
      body.append(el("p", "resnote", t("res_empty")));
    }
    const bt = el("div", "qbtns");
    const of = el("button", "btn primary", t("res_open_files")); of.addEventListener("click", () => openWhat({ what: "selected", name }));
    const orp = el("button", "btn", t("open_report"));
    orp.addEventListener("click", () => window.open(`/report/${encodeURIComponent(name)}/?t=${encodeURIComponent(token)}`, "_blank"));
    const oa = el("button", "btn ghost", t("open_folder")); oa.addEventListener("click", () => openWhat({ what: "case", name }));
    bt.append(oa, orp, of);
    body.append(bt);
    m.hidden = false;
  }
  $("resclose").addEventListener("click", () => ($("resmodal").hidden = true));
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !$("resmodal").hidden) { $("resmodal").hidden = true; return; }
    if (e.key === "Escape" && !$("modal").hidden) $("qcancel").click();
  });
  function localConfirm(text) {
    return new Promise((resolve) => {
      const m = $("modal");
      if (!m.hidden) return resolve(false);
      m.querySelector(".dialog").classList.add("danger");
      $("qtitle").textContent = t("stop"); $("qtext").textContent = text; $("qbody").replaceChildren();
      const ok = $("qok"); ok.className = "btn primary danger"; ok.disabled = false; ok.textContent = t("stop");
      const done = (v) => { m.hidden = true; m.querySelector(".dialog").classList.remove("danger"); resolve(v); };
      ok.onclick = () => done(true); $("qcancel").onclick = () => done(false);
      m.hidden = false;
    });
  }
  $("stopbtn").addEventListener("click", safe(async () => {
    if (await localConfirm(t("stop_q"))) { await api("/api/stop", {}); await poll(); }
  }));

  // closing the window quits FormatBack (a reload asks again at once, so the server stays)
  window.addEventListener("pagehide", () => {
    try {
      fetch("/api/bye", { method: "POST", keepalive: true, body: "{}",
        headers: { "Content-Type": "application/json", "X-Token": token } });
    } catch (e) { /* closing anyway */ }
  });

  applyStatic();
  poll(); pollLog();
  setInterval(poll, 1000);
  setInterval(pollLog, 1000);
})();

(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const dropZone = $("dropZone");
  const fileInput = $("fileInput");
  const vtToggle = $("vtToggle");
  const vtKey = $("vtKey");
  const loadingBar = $("loadingBar");
  const errorBox = $("errorBox");
  const resultSection = $("resultSection");
  const copyReport = $("copyReport");

  let lastReport = null;

  function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  function addTechRow(container, label, value) {
    const row = document.createElement("div");
    row.className = "tech-kv";
    const s = document.createElement("span");
    s.textContent = label;
    const st = document.createElement("strong");
    st.textContent = value;
    row.append(s, st);
    container.appendChild(row);
  }

  function renderReport(report) {
    lastReport = report;
    const card = $("verdictCard");
    card.className = `card verdict-card ${report.color}`;
    $("scoreNum").textContent = String(report.risk_score);
    $("verdictPill").textContent = report.verdict;
    $("fileName").textContent = report.file.name;
    $("verdictSummary").textContent = report.summary;
    $("fileMagic").textContent = report.file.magic_type;
    $("fileSize").textContent = formatBytes(report.file.size_bytes);
    $("sigStatus").textContent = report.signature?.status || "skipped";
    $("fileSha256").textContent = report.hashes.sha256;

    // Reasons list (using textContent to prevent XSS from malicious filenames/strings)
    const rList = $("reasonsList");
    rList.innerHTML = "";
    for (const r of report.reasons) {
      const item = document.createElement("div");
      item.className = "reason-item";
      const pts = document.createElement("div");
      const val = r.points;
      pts.className = `pts ${val < 0 ? "neg" : val === 0 ? "zero" : val >= 25 ? "pos" : "mid"}`;
      pts.textContent = val > 0 ? `+${val}` : String(val);

      const textWrap = document.createElement("div");
      const title = document.createElement("div");
      title.className = "reason-title";
      title.textContent = r.title;
      const detail = document.createElement("div");
      detail.className = "reason-detail";
      detail.textContent = r.detail;
      textWrap.append(title, detail);
      item.append(pts, textWrap);
      rList.appendChild(item);
    }

    // Technical details
    const tech = $("techDetails");
    tech.innerHTML = "";
    addTechRow(tech, "MD5", report.hashes.md5);
    addTechRow(tech, "SHA-1", report.hashes.sha1);
    if (report.signature?.signer) {
      addTechRow(tech, "Publisher", report.signature.signer);
    }

    if (report.pe?.is_pe) {
      addTechRow(tech, "PE Architecture", report.pe.architecture);
      addTechRow(tech, "Overall Entropy", `${report.pe.overall_entropy} / 8.0`);
      addTechRow(tech, "UAC Level", report.pe.uac_level);
      addTechRow(tech, "Overlay Data", formatBytes(report.pe.overlay_bytes || 0));
    }

    if (report.archive?.is_zip) {
      addTechRow(tech, "Archive Entries", String(report.archive.entry_count));
      addTechRow(tech, "Compression Ratio", `${report.archive.compression_ratio}x`);
      addTechRow(tech, "Encrypted Files", String(report.archive.encrypted_entries));
      addTechRow(tech, "Executables Inside", String(report.archive.executables_inside.length));
    }

    if (report.virustotal?.checked) {
      if (report.virustotal.found) {
        addTechRow(tech, "VirusTotal", `${report.virustotal.malicious} mal / ${report.virustotal.suspicious} susp`);
      } else {
        addTechRow(tech, "VirusTotal", report.virustotal.message || "Not found");
      }
    }

    // PE Section entropy bars
    const entWrap = $("entropyWrap");
    const entBars = $("entropyBars");
    entBars.innerHTML = "";
    if (report.pe?.is_pe && Array.isArray(report.pe.sections) && report.pe.sections.length) {
      entWrap.classList.remove("hidden");
      for (const sec of report.pe.sections) {
        const row = document.createElement("div");
        row.className = "ent-row";
        const name = document.createElement("span");
        name.textContent = sec.name;
        const track = document.createElement("div");
        track.className = "ent-track";
        const fill = document.createElement("div");
        const pct = Math.min(100, Math.round((sec.entropy / 8.0) * 100));
        fill.className = `ent-fill ${sec.entropy >= 7.2 ? "bad" : sec.entropy >= 6.5 ? "warn" : ""}`;
        fill.style.width = `${pct}%`;
        track.appendChild(fill);
        const val = document.createElement("span");
        val.textContent = sec.entropy.toFixed(2);
        row.append(name, track, val);
        entBars.appendChild(row);
      }
    } else {
      entWrap.classList.add("hidden");
    }

    resultSection.classList.remove("hidden");
  }

  async function scanFile(file) {
    errorBox.classList.add("hidden");
    resultSection.classList.add("hidden");
    loadingBar.classList.remove("hidden");

    try {
      const headers = {
        "X-File-Name": encodeURIComponent(file.name),
        "X-Check-VT": vtToggle.checked ? "1" : "0",
      };
      if (vtToggle.checked && vtKey.value.trim()) {
        headers["X-VT-Key"] = vtKey.value.trim();
      }
      const res = await fetch("/api/scan", {
        method: "POST",
        headers,
        body: file,
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      renderReport(data);
    } catch (err) {
      errorBox.textContent = `Scan failed: ${err.message}`;
      errorBox.classList.remove("hidden");
    } finally {
      loadingBar.classList.add("hidden");
    }
  }

  vtToggle.addEventListener("change", () => {
    vtKey.classList.toggle("hidden", !vtToggle.checked);
  });

  fileInput.addEventListener("change", () => {
    if (fileInput.files.length) scanFile(fileInput.files[0]);
    fileInput.value = "";
  });

  dropZone.addEventListener("click", (e) => {
    if (e.target.closest(".vt-opt") || e.target.closest("label.btn")) return;
    fileInput.click();
  });

  ["dragenter", "dragover"].forEach((evt) => {
    dropZone.addEventListener(evt, (e) => {
      e.preventDefault();
      dropZone.classList.add("dragover");
    });
  });
  ["dragleave", "drop"].forEach((evt) => {
    dropZone.addEventListener(evt, (e) => {
      e.preventDefault();
      dropZone.classList.remove("dragover");
    });
  });
  dropZone.addEventListener("drop", (e) => {
    if (e.dataTransfer?.files?.length) scanFile(e.dataTransfer.files[0]);
  });

  copyReport.addEventListener("click", async () => {
    if (!lastReport) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(lastReport, null, 2));
      copyReport.textContent = "Copied!";
      setTimeout(() => { copyReport.textContent = "Copy JSON Report"; }, 1400);
    } catch {
      copyReport.textContent = "Copy failed";
    }
  });
})();

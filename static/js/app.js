(() => {
  "use strict";

  const state = {
    files: [],
    stats: null,
    statusFilter: "ALL",
    tagFilter: "ALL",
    searchQuery: "",
    sortBy: "newest",
    activeTab: "vault",
    selectedFile: null,
    decryptTarget: null,
    deleteTarget: null,
    inspectTargetId: null,
  };

  const minPasswordLen = Number(document.body.dataset.minPasswordLen || 6);
  const maxFileMb = Number(document.body.dataset.maxFileMb || 50);

  const els = {
    healthPill: document.getElementById("global-health-pill"),
    healthText: document.getElementById("global-health-text"),
    btnVerifyAll: document.getElementById("btn-verify-all"),
    kpiTotalFiles: document.getElementById("kpi-total-files"),
    kpiStorageRatio: document.getElementById("kpi-storage-ratio"),
    kpiVerifiedCount: document.getElementById("kpi-verified-count"),
    kpiVerifiedRate: document.getElementById("kpi-verified-rate"),
    kpiAlertCard: document.getElementById("kpi-alert-card"),
    kpiTamperedCount: document.getElementById("kpi-tampered-count"),
    kpiAuditAlerts: document.getElementById("kpi-audit-alerts"),
    kpiTotalChecks: document.getElementById("kpi-total-checks"),
    kpiLastScan: document.getElementById("kpi-last-scan"),
    tabCountFiles: document.getElementById("tab-count-files"),
    tabCountChecks: document.getElementById("tab-count-checks"),
    tabCountAudits: document.getElementById("tab-count-audits"),
    dropzone: document.getElementById("dropzone"),
    fileInput: document.getElementById("file-input"),
    dropzoneEmpty: document.getElementById("dropzone-empty"),
    dropzoneSelected: document.getElementById("dropzone-selected"),
    selectedFileName: document.getElementById("selected-file-name"),
    selectedFileMeta: document.getElementById("selected-file-meta"),
    btnClearFile: document.getElementById("btn-clear-file"),
    uploadForm: document.getElementById("upload-form"),
    uploadPassword: document.getElementById("upload-password"),
    uploadPasswordConfirm: document.getElementById("upload-password-confirm"),
    strengthFill: document.getElementById("strength-fill"),
    strengthLabel: document.getElementById("strength-label"),
    passwordMatchHint: document.getElementById("password-match-hint"),
    uploadTags: document.getElementById("upload-tags"),
    uploadNotes: document.getElementById("upload-notes"),
    uploadError: document.getElementById("upload-error"),
    btnUploadSubmit: document.getElementById("btn-upload-submit"),
    uploadBtnLabel: document.getElementById("upload-btn-label"),
    searchInput: document.getElementById("search-input"),
    filterTag: document.getElementById("filter-tag"),
    sortSelect: document.getElementById("sort-select"),
    filesTbody: document.getElementById("files-tbody"),
    filesEmpty: document.getElementById("files-empty"),
    checksTbody: document.getElementById("checks-tbody"),
    auditsTbody: document.getElementById("audits-tbody"),
    auditSeverityFilter: document.getElementById("audit-severity-filter"),
    btnRefreshChecks: document.getElementById("btn-refresh-checks"),
    btnRefreshAudits: document.getElementById("btn-refresh-audits"),
    decryptModal: document.getElementById("decrypt-modal"),
    decryptForm: document.getElementById("decrypt-form"),
    decryptSubtitle: document.getElementById("decrypt-file-subtitle"),
    decryptTamperWarning: document.getElementById("decrypt-tamper-warning"),
    decryptPassword: document.getElementById("decrypt-password"),
    decryptError: document.getElementById("decrypt-error"),
    btnDecryptConfirm: document.getElementById("btn-decrypt-confirm"),
    inspectModal: document.getElementById("inspect-modal"),
    inspectSubtitle: document.getElementById("inspect-subtitle"),
    inspectBody: document.getElementById("inspect-body"),
    deleteModal: document.getElementById("delete-modal"),
    deleteFileName: document.getElementById("delete-file-name"),
    btnDeleteConfirm: document.getElementById("btn-delete-confirm"),
    toastContainer: document.getElementById("toast-container"),
  };

  function escapeHtml(value) {
    return String(value ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function formatBytes(bytes) {
    const num = Number(bytes || 0);
    if (num < 1024) return `${num} B`;
    const units = ["KiB", "MiB", "GiB"];
    let val = num;
    let idx = -1;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx += 1;
    }
    return `${val.toFixed(val >= 10 ? 1 : 2)} ${units[idx]}`;
  }

  function formatDate(isoString) {
    if (!isoString) return "Never";
    const dt = new Date(isoString);
    if (Number.isNaN(dt.getTime())) return isoString;
    return dt.toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  }

  function shortHash(hash) {
    if (!hash) return "—";
    if (hash.length <= 16) return hash;
    return `${hash.slice(0, 8)}…${hash.slice(-8)}`;
  }

  function showToast(message, type = "info") {
    const node = document.createElement("div");
    node.className = `toast toast-${type}`;
    node.textContent = message;
    els.toastContainer.appendChild(node);
    setTimeout(() => {
      node.remove();
    }, 4200);
  }

  async function apiJson(url, options = {}) {
    const res = await fetch(url, options);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || `Request failed (${res.status})`);
      err.status = res.status;
      err.payload = data;
      throw err;
    }
    return data;
  }

  function statusBadgeHtml(status) {
    if (status === "VERIFIED" || status === "PASSED") {
      return `<span class="badge badge-verified">${escapeHtml(status)}</span>`;
    }
    if (status === "TAMPERED") {
      return `<span class="badge badge-tampered">TAMPERED</span>`;
    }
    if (status === "MISSING") {
      return `<span class="badge badge-missing">MISSING</span>`;
    }
    return `<span class="badge badge-neutral">${escapeHtml(status)}</span>`;
  }

  function severityBadgeHtml(severity) {
    if (severity === "CRITICAL") {
      return `<span class="badge badge-critical">CRITICAL</span>`;
    }
    if (severity === "WARNING") {
      return `<span class="badge badge-warning">WARNING</span>`;
    }
    return `<span class="badge badge-info">INFO</span>`;
  }

  function evaluatePasswordStrength(pw) {
    if (!pw) return { score: 0, label: "Enter passphrase", color: "transparent" };
    let score = 0;
    if (pw.length >= minPasswordLen) score += 1;
    if (pw.length >= 10) score += 1;
    if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score += 1;
    if (/\d/.test(pw)) score += 1;
    if (/[^A-Za-z0-9]/.test(pw)) score += 1;

    if (pw.length < minPasswordLen || score <= 1) {
      return { score: 25, label: "Weak", color: "#f43f5e" };
    }
    if (score === 2) {
      return { score: 50, label: "Fair", color: "#f59e0b" };
    }
    if (score === 3 || score === 4) {
      return { score: 75, label: "Strong", color: "#38bdf8" };
    }
    return { score: 100, label: "Very Strong", color: "#10b981" };
  }

  function updatePasswordUi() {
    const pw = els.uploadPassword.value;
    const confirm = els.uploadPasswordConfirm.value;
    const strength = evaluatePasswordStrength(pw);

    els.strengthFill.style.width = `${strength.score}%`;
    els.strengthFill.style.backgroundColor = strength.color;
    els.strengthLabel.textContent = strength.label;

    if (!confirm) {
      els.passwordMatchHint.textContent = "";
      els.passwordMatchHint.className = "field-hint";
    } else if (pw === confirm) {
      els.passwordMatchHint.textContent = "Passphrases match.";
      els.passwordMatchHint.className = "field-hint text-emerald";
    } else {
      els.passwordMatchHint.textContent = "Passphrases do not match.";
      els.passwordMatchHint.className = "field-hint text-rose";
    }
  }

  function setSelectedFile(file) {
    state.selectedFile = file;
    els.uploadError.classList.add("hidden");
    if (!file) {
      els.fileInput.value = "";
      els.dropzoneEmpty.classList.remove("hidden");
      els.dropzoneSelected.classList.add("hidden");
      return;
    }
    els.selectedFileName.textContent = file.name;
    els.selectedFileMeta.textContent = `${formatBytes(file.size)} · ${file.type || "application/octet-stream"}`;
    els.dropzoneEmpty.classList.add("hidden");
    els.dropzoneSelected.classList.remove("hidden");
  }

  function renderStats(stats) {
    state.stats = stats;
    const total = stats.total_files || 0;
    const verified = stats.verified_count || 0;
    const incidents = (stats.tampered_count || 0) + (stats.missing_count || 0);

    els.kpiTotalFiles.textContent = String(total);
    els.kpiStorageRatio.textContent = `${formatBytes(stats.total_original_bytes)} plaintext → ${formatBytes(stats.total_encrypted_bytes)} sealed`;
    els.kpiVerifiedCount.textContent = String(verified);
    const pct = total > 0 ? Math.round((verified / total) * 100) : 100;
    els.kpiVerifiedRate.textContent = `${pct}% healthy baseline`;

    els.kpiTamperedCount.textContent = String(incidents);
    els.kpiTamperedCount.className = `kpi-value ${incidents > 0 ? "text-rose" : ""}`;
    els.kpiAlertCard.classList.toggle("kpi-danger", incidents > 0);
    els.kpiAuditAlerts.textContent = `${stats.alert_count || 0} warning/critical events logged`;

    els.kpiTotalChecks.textContent = String(stats.total_checks || 0);
    els.kpiLastScan.textContent = stats.last_scan_at ? `Last scan: ${formatDate(stats.last_scan_at)}` : "No scan recorded yet";

    els.tabCountFiles.textContent = String(total);
    els.tabCountChecks.textContent = String(stats.total_checks || 0);

    if (incidents > 0) {
      els.healthPill.className = "health-pill health-alert";
      els.healthText.textContent = `TAMPER ALERT: ${incidents} FILE(S)`;
    } else if (total > 0) {
      els.healthPill.className = "health-pill health-ok";
      els.healthText.textContent = "ALL VAULT FILES INTACT";
    } else {
      els.healthPill.className = "health-pill health-neutral";
      els.healthText.textContent = "VAULT READY · EMPTY";
    }

    // Update tag filter dropdown while keeping current selection
    const currentTag = state.tagFilter;
    const tagOptions = ['<option value="ALL">All tags</option>'];
    (stats.tags || []).forEach((item) => {
      const t = escapeHtml(item.tag);
      tagOptions.push(`<option value="${t}">#${t} (${item.count})</option>`);
    });
    els.filterTag.innerHTML = tagOptions.join("");
    if (currentTag !== "ALL" && (stats.tags || []).some((t) => t.tag === currentTag)) {
      els.filterTag.value = currentTag;
    } else {
      state.tagFilter = "ALL";
      els.filterTag.value = "ALL";
    }
  }

  function renderFiles(files) {
    state.files = files;
    if (!files.length) {
      els.filesTbody.innerHTML = "";
      els.filesEmpty.classList.remove("hidden");
      return;
    }
    els.filesEmpty.classList.add("hidden");

    const rowsHtml = files.map((file) => {
      const tagsHtml = (file.tags || [])
        .map((t) => `<span class="tag-chip">#${escapeHtml(t)}</span>`)
        .join("");

      return `
        <tr data-file-id="${escapeHtml(file.id)}">
          <td>
            <div class="file-title">${escapeHtml(file.original_name)}</div>
            <div class="file-sub">${escapeHtml(file.mime_type)} · ${escapeHtml(file.cipher_algorithm)}</div>
            ${tagsHtml ? `<div class="tag-row">${tagsHtml}</div>` : ""}
          </td>
          <td>
            <div>${escapeHtml(formatBytes(file.original_size))}</div>
            <div class="file-sub">${escapeHtml(formatBytes(file.encrypted_size))} sealed</div>
          </td>
          <td>
            <button
              type="button"
              class="hash-pill"
              data-copy="${escapeHtml(file.ciphertext_sha256)}"
              title="Copy full ciphertext SHA-256"
            >
              <span>${escapeHtml(shortHash(file.ciphertext_sha256))}</span>
            </button>
          </td>
          <td>${statusBadgeHtml(file.status)}</td>
          <td class="file-sub">${escapeHtml(formatDate(file.last_verified_at))}</td>
          <td class="text-right">
            <div class="row-actions">
              <button type="button" class="btn btn-ghost btn-sm" data-action="verify" data-id="${escapeHtml(file.id)}">Verify</button>
              <button type="button" class="btn btn-secondary btn-sm" data-action="decrypt" data-id="${escapeHtml(file.id)}">Decrypt</button>
              <button type="button" class="btn btn-ghost btn-sm" data-action="inspect" data-id="${escapeHtml(file.id)}">Inspect</button>
              <button type="button" class="btn btn-ghost btn-sm text-rose" data-action="delete" data-id="${escapeHtml(file.id)}">Delete</button>
            </div>
          </td>
        </tr>
      `;
    });

    els.filesTbody.innerHTML = rowsHtml.join("");
  }

  function renderChecks(checks) {
    if (!checks.length) {
      els.checksTbody.innerHTML = `<tr><td colspan="6" class="muted">No integrity checks recorded yet.</td></tr>`;
      return;
    }
    els.checksTbody.innerHTML = checks.map((c) => {
      const actualShort = c.actual_sha256 ? shortHash(c.actual_sha256) : "MISSING";
      return `
        <tr>
          <td class="file-title">${escapeHtml(c.original_name)}</td>
          <td><span class="badge badge-neutral">${escapeHtml(c.check_type)}</span></td>
          <td>${statusBadgeHtml(c.result)}</td>
          <td class="mono file-sub">
            <div>exp: ${escapeHtml(shortHash(c.expected_sha256))}</div>
            <div>obs: ${escapeHtml(actualShort)}</div>
          </td>
          <td>${escapeHtml(c.details)}</td>
          <td class="file-sub">${escapeHtml(formatDate(c.checked_at))}</td>
        </tr>
      `;
    }).join("");
  }

  function renderAudits(logs) {
    els.tabCountAudits.textContent = String(logs.length);
    if (!logs.length) {
      els.auditsTbody.innerHTML = `<tr><td colspan="5" class="muted">No audit events recorded for this filter.</td></tr>`;
      return;
    }
    els.auditsTbody.innerHTML = logs.map((log) => `
      <tr>
        <td>${severityBadgeHtml(log.severity)}</td>
        <td><span class="mono">${escapeHtml(log.event_type)}</span></td>
        <td class="file-title">${escapeHtml(log.file_name_snapshot)}</td>
        <td>${escapeHtml(log.message)}</td>
        <td class="file-sub">${escapeHtml(formatDate(log.created_at))}</td>
      </tr>
    `).join("");
  }

  async function refreshAll() {
    const params = new URLSearchParams({
      q: state.searchQuery,
      status: state.statusFilter,
      tag: state.tagFilter,
      sort: state.sortBy,
    });
    const severity = els.auditSeverityFilter.value || "ALL";

    const [stats, filesRes, checksRes, auditsRes] = await Promise.all([
      apiJson("/api/stats"),
      apiJson(`/api/files?${params.toString()}`),
      apiJson("/api/integrity-checks?limit=50"),
      apiJson(`/api/audit-logs?limit=60&severity=${encodeURIComponent(severity)}`),
    ]);

    renderStats(stats);
    renderFiles(filesRes.files || []);
    renderChecks(checksRes.checks || []);
    renderAudits(auditsRes.logs || []);
  }

  function openModal(id) {
    const modal = document.getElementById(id);
    if (modal) modal.classList.remove("hidden");
  }

  function closeModal(id) {
    const modal = document.getElementById(id);
    if (modal) modal.classList.add("hidden");
  }

  function openDecryptModal(fileId) {
    const file = state.files.find((f) => f.id === fileId);
    if (!file) return;
    state.decryptTarget = file;
    els.decryptSubtitle.textContent = `${file.original_name} (${formatBytes(file.original_size)})`;
    els.decryptPassword.value = "";
    els.decryptError.classList.add("hidden");

    if (file.status !== "VERIFIED") {
      els.decryptTamperWarning.textContent =
        `Warning: file status is currently ${file.status}. Decryption will be blocked if integrity verification fails.`;
      els.decryptTamperWarning.classList.remove("hidden");
    } else {
      els.decryptTamperWarning.classList.add("hidden");
    }

    openModal("decrypt-modal");
    setTimeout(() => els.decryptPassword.focus(), 40);
  }

  async function openInspectModal(fileId) {
    state.inspectTargetId = fileId;
    els.inspectSubtitle.textContent = "Loading cryptographic metadata…";
    els.inspectBody.innerHTML = `<p class="muted">Loading…</p>`;
    openModal("inspect-modal");

    try {
      const details = await apiJson(`/api/files/${encodeURIComponent(fileId)}`);
      els.inspectSubtitle.textContent = `${details.original_name} · ID ${details.id}`;

      const checksRows = (details.integrity_checks || [])
        .map((c) => `
          <tr>
            <td><span class="badge badge-neutral">${escapeHtml(c.check_type)}</span></td>
            <td>${statusBadgeHtml(c.result)}</td>
            <td>${escapeHtml(c.details)}</td>
            <td class="file-sub">${escapeHtml(formatDate(c.checked_at))}</td>
          </tr>
        `)
        .join("");

      els.inspectBody.innerHTML = `
        <div class="telemetry-grid">
          <div class="telemetry-item">
            <div class="telemetry-key">Integrity Status</div>
            <div>${statusBadgeHtml(details.status)}</div>
          </div>
          <div class="telemetry-item">
            <div class="telemetry-key">Cipher &amp; KDF</div>
            <div class="telemetry-val">${escapeHtml(details.cipher_algorithm)} / ${escapeHtml(details.kdf_algorithm)} (${escapeHtml(details.kdf_iterations)} rounds)</div>
          </div>
          <div class="telemetry-item">
            <div class="telemetry-key">Salt (128-bit Hex)</div>
            <div class="telemetry-val">${escapeHtml(details.salt_hex)}</div>
          </div>
          <div class="telemetry-item">
            <div class="telemetry-key">GCM Nonce (96-bit Hex)</div>
            <div class="telemetry-val">${escapeHtml(details.nonce_hex)}</div>
          </div>
          <div class="telemetry-item full">
            <div class="telemetry-key">Plaintext SHA-256</div>
            <div class="telemetry-val">${escapeHtml(details.plaintext_sha256)}</div>
          </div>
          <div class="telemetry-item full">
            <div class="telemetry-key">Ciphertext (.vault) SHA-256</div>
            <div class="telemetry-val">${escapeHtml(details.ciphertext_sha256)}</div>
          </div>
          <div class="telemetry-item">
            <div class="telemetry-key">Created / Last Verified</div>
            <div class="telemetry-val">${escapeHtml(formatDate(details.created_at))}<br>${escapeHtml(formatDate(details.last_verified_at))}</div>
          </div>
          <div class="telemetry-item">
            <div class="telemetry-key">Last Decrypted / Notes</div>
            <div class="telemetry-val">${escapeHtml(formatDate(details.last_decrypted_at))}<br>${escapeHtml(details.notes || "—")}</div>
          </div>
        </div>

        <div class="security-lab">
          <h4>Security Verification Lab: Live Tamper Detection Test</h4>
          <p>
            Simulate unauthorized disk modification by flipping 1 bit in the encrypted <code>.vault</code> container without updating SQLite. Then run verification to confirm SHA-256 &amp; AES-GCM tamper detection catches it.
          </p>
          <div class="lab-actions">
            <button type="button" id="btn-lab-tamper" class="btn btn-warning-outline btn-sm">Simulate 1-Bit Disk Tamper</button>
            <button type="button" id="btn-lab-verify" class="btn btn-secondary btn-sm">Run Integrity Check Now</button>
          </div>
          <div id="lab-output" class="mono file-sub hidden"></div>
        </div>

        <div>
          <h4 style="margin:0 0 8px;font-size:13.5px;">File Integrity Check Timeline</h4>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Result</th>
                  <th>Details</th>
                  <th>Checked At</th>
                </tr>
              </thead>
              <tbody>${checksRows || '<tr><td colspan="4" class="muted">No checks logged.</td></tr>'}</tbody>
            </table>
          </div>
        </div>
      `;

      const labTamperBtn = document.getElementById("btn-lab-tamper");
      const labVerifyBtn = document.getElementById("btn-lab-verify");
      const labOutput = document.getElementById("lab-output");

      labTamperBtn.addEventListener("click", async () => {
        labTamperBtn.disabled = true;
        try {
          const res = await apiJson(`/api/files/${encodeURIComponent(fileId)}/simulate-tamper`, {
            method: "POST",
          });
          labOutput.textContent = `Modified disk SHA-256: ${res.modified_disk_sha256}`;
          labOutput.classList.remove("hidden");
          showToast("Simulated 1-bit disk tamper. Click 'Run Integrity Check Now' to detect it.", "warning");
          await refreshAll();
        } catch (err) {
          showToast(err.message, "error");
        } finally {
          labTamperBtn.disabled = false;
        }
      });

      labVerifyBtn.addEventListener("click", async () => {
        labVerifyBtn.disabled = true;
        try {
          const outcome = await apiJson(`/api/files/${encodeURIComponent(fileId)}/verify`, {
            method: "POST",
          });
          showToast(
            outcome.status === "VERIFIED"
              ? `Verified '${outcome.original_name}': SHA-256 intact.`
              : `Alert on '${outcome.original_name}': ${outcome.status}!`,
            outcome.status === "VERIFIED" ? "success" : "error"
          );
          await refreshAll();
          await openInspectModal(fileId);
        } catch (err) {
          showToast(err.message, "error");
        } finally {
          labVerifyBtn.disabled = false;
        }
      });
    } catch (err) {
      els.inspectBody.innerHTML = `<div class="inline-alert">${escapeHtml(err.message)}</div>`;
    }
  }

  function openDeleteModal(fileId) {
    const file = state.files.find((f) => f.id === fileId);
    if (!file) return;
    state.deleteTarget = file;
    els.deleteFileName.textContent = file.original_name;
    openModal("delete-modal");
  }

  async function verifySingleFile(fileId) {
    try {
      const res = await apiJson(`/api/files/${encodeURIComponent(fileId)}/verify`, {
        method: "POST",
      });
      showToast(
        res.status === "VERIFIED"
          ? `Integrity verified: ${res.original_name}`
          : `Integrity alert (${res.status}): ${res.original_name}`,
        res.status === "VERIFIED" ? "success" : "error"
      );
      await refreshAll();
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  // Event Listeners
  els.dropzone.addEventListener("click", (e) => {
    if (e.target.closest("#btn-clear-file")) return;
    els.fileInput.click();
  });

  els.dropzone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      els.fileInput.click();
    }
  });

  els.fileInput.addEventListener("change", () => {
    const [file] = els.fileInput.files || [];
    if (file) setSelectedFile(file);
  });

  els.btnClearFile.addEventListener("click", (e) => {
    e.stopPropagation();
    setSelectedFile(null);
  });

  ["dragenter", "dragover"].forEach((evt) => {
    els.dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      els.dropzone.classList.add("dragover");
    });
  });

  ["dragleave", "drop"].forEach((evt) => {
    els.dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      els.dropzone.classList.remove("dragover");
    });
  });

  els.dropzone.addEventListener("drop", (e) => {
    const [file] = e.dataTransfer?.files || [];
    if (file) setSelectedFile(file);
  });

  els.uploadPassword.addEventListener("input", updatePasswordUi);
  els.uploadPasswordConfirm.addEventListener("input", updatePasswordUi);

  document.querySelectorAll(".toggle-visibility").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = document.getElementById(btn.dataset.target);
      if (!target) return;
      const isHidden = target.type === "password";
      target.type = isHidden ? "text" : "password";
      btn.textContent = isHidden ? "Hide" : "Show";
    });
  });

  document.querySelectorAll(".quick-tag").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tag = btn.dataset.tag;
      const existing = els.uploadTags.value
        .split(",")
        .map((t) => t.trim().toLowerCase())
        .filter(Boolean);
      if (!existing.includes(tag)) {
        existing.push(tag);
        els.uploadTags.value = existing.join(", ");
      }
    });
  });

  els.uploadForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    els.uploadError.classList.add("hidden");

    const file = state.selectedFile;
    const password = els.uploadPassword.value;
    const confirm = els.uploadPasswordConfirm.value;

    if (!file) {
      els.uploadError.textContent = "Please select or drop a file to encrypt.";
      els.uploadError.classList.remove("hidden");
      return;
    }
    if (file.size > maxFileMb * 1024 * 1024) {
      els.uploadError.textContent = `File exceeds the ${maxFileMb} MiB limit.`;
      els.uploadError.classList.remove("hidden");
      return;
    }
    if (password.length < minPasswordLen) {
      els.uploadError.textContent = `Passphrase must be at least ${minPasswordLen} characters.`;
      els.uploadError.classList.remove("hidden");
      return;
    }
    if (password !== confirm) {
      els.uploadError.textContent = "Passphrase confirmation does not match.";
      els.uploadError.classList.remove("hidden");
      return;
    }

    const formData = new FormData();
    formData.append("file", file);
    formData.append("password", password);
    formData.append("tags", els.uploadTags.value);
    formData.append("notes", els.uploadNotes.value);

    els.btnUploadSubmit.disabled = true;
    els.uploadBtnLabel.textContent = "Encrypting & Sealing…";

    try {
      const res = await apiJson("/api/files", {
        method: "POST",
        body: formData,
      });
      showToast(`Encrypted '${res.file.original_name}' with AES-256-GCM.`, "success");
      els.uploadForm.reset();
      setSelectedFile(null);
      updatePasswordUi();
      await refreshAll();
    } catch (err) {
      els.uploadError.textContent = err.message;
      els.uploadError.classList.remove("hidden");
    } finally {
      els.btnUploadSubmit.disabled = false;
      els.uploadBtnLabel.textContent = "Encrypt & Seal in Vault";
    }
  });

  els.btnVerifyAll.addEventListener("click", async () => {
    els.btnVerifyAll.disabled = true;
    els.btnVerifyAll.classList.add("spin");
    try {
      const report = await apiJson("/api/verify-all", { method: "POST" });
      if (report.tampered > 0 || report.missing > 0) {
        showToast(
          `Scan complete: ${report.verified} verified, ${report.tampered} tampered, ${report.missing} missing.`,
          "error"
        );
      } else {
        showToast(
          `Global scan passed: all ${report.total_scanned} vault file(s) intact.`,
          "success"
        );
      }
      await refreshAll();
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      els.btnVerifyAll.disabled = false;
      els.btnVerifyAll.classList.remove("spin");
    }
  });

  // Tabs
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tab = btn.dataset.tab;
      state.activeTab = tab;
      document.querySelectorAll(".tab-btn").forEach((b) => {
        const active = b.dataset.tab === tab;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", String(active));
      });
      document.querySelectorAll(".tab-pane").forEach((pane) => {
        pane.classList.toggle("active", pane.id === `tab-${tab}`);
      });
    });
  });

  // Search & Filters
  let searchTimer = null;
  els.searchInput.addEventListener("input", () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      state.searchQuery = els.searchInput.value;
      refreshAll();
    }, 180);
  });

  document.querySelectorAll(".pill-filter").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.statusFilter = btn.dataset.status;
      document.querySelectorAll(".pill-filter").forEach((p) => {
        p.classList.toggle("active", p.dataset.status === state.statusFilter);
      });
      refreshAll();
    });
  });

  els.filterTag.addEventListener("change", () => {
    state.tagFilter = els.filterTag.value;
    refreshAll();
  });

  els.sortSelect.addEventListener("change", () => {
    state.sortBy = els.sortSelect.value;
    refreshAll();
  });

  els.auditSeverityFilter.addEventListener("change", refreshAll);
  els.btnRefreshChecks.addEventListener("click", refreshAll);
  els.btnRefreshAudits.addEventListener("click", refreshAll);

  // Table Row Actions + Copy Hash
  els.filesTbody.addEventListener("click", async (e) => {
    const copyBtn = e.target.closest("[data-copy]");
    if (copyBtn) {
      const hashVal = copyBtn.dataset.copy;
      try {
        await navigator.clipboard.writeText(hashVal);
        showToast("Copied full SHA-256 digest to clipboard.", "info");
      } catch {
        showToast("Clipboard unavailable in this browser context.", "warning");
      }
      return;
    }

    const actionBtn = e.target.closest("[data-action]");
    if (!actionBtn) return;
    const { action, id } = actionBtn.dataset;
    if (action === "verify") await verifySingleFile(id);
    if (action === "decrypt") openDecryptModal(id);
    if (action === "inspect") await openInspectModal(id);
    if (action === "delete") openDeleteModal(id);
  });

  // Decrypt Form
  els.decryptForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.decryptTarget) return;
    els.decryptError.classList.add("hidden");
    els.btnDecryptConfirm.disabled = true;
    els.btnDecryptConfirm.textContent = "Decrypting…";

    try {
      const res = await fetch(`/api/files/${encodeURIComponent(state.decryptTarget.id)}/decrypt`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: els.decryptPassword.value }),
      });

      if (!res.ok) {
        const errPayload = await res.json().catch(() => ({}));
        throw new Error(errPayload.error || `Decryption failed (${res.status})`);
      }

      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = state.decryptTarget.original_name;
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);

      showToast(`Decrypted & verified '${state.decryptTarget.original_name}'.`, "success");
      closeModal("decrypt-modal");
      await refreshAll();
    } catch (err) {
      els.decryptError.textContent = err.message;
      els.decryptError.classList.remove("hidden");
      await refreshAll();
    } finally {
      els.btnDecryptConfirm.disabled = false;
      els.btnDecryptConfirm.textContent = "Verify & Decrypt";
    }
  });

  // Delete Confirm
  els.btnDeleteConfirm.addEventListener("click", async () => {
    if (!state.deleteTarget) return;
    els.btnDeleteConfirm.disabled = true;
    try {
      const res = await apiJson(`/api/files/${encodeURIComponent(state.deleteTarget.id)}`, {
        method: "DELETE",
      });
      showToast(`Purged '${res.original_name}' from vault.`, "warning");
      closeModal("delete-modal");
      await refreshAll();
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      els.btnDeleteConfirm.disabled = false;
    }
  });

  // Modal Close Controls
  document.querySelectorAll("[data-close-modal]").forEach((btn) => {
    btn.addEventListener("click", () => closeModal(btn.dataset.closeModal));
  });

  document.querySelectorAll(".modal-backdrop").forEach((backdrop) => {
    backdrop.addEventListener("click", (e) => {
      if (e.target === backdrop) backdrop.classList.add("hidden");
    });
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      document.querySelectorAll(".modal-backdrop").forEach((m) => m.classList.add("hidden"));
    }
  });

  // Initial Load
  updatePasswordUi();
  refreshAll().catch((err) => {
    showToast(`Failed to initialize dashboard: ${err.message}`, "error");
  });
})();

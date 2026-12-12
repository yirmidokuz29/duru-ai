(() => {
  let csrfToken = "";
  let currentOrder = [];

  const el = (tag, attrs = {}, children = []) => {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = v;
      else node.setAttribute(k, v);
    }
    for (const child of children) {
      if (typeof child === "string") node.appendChild(document.createTextNode(child));
      else if (child) node.appendChild(child);
    }
    return node;
  };

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("duru_theme", theme);
  }

  const savedTheme = localStorage.getItem("duru_theme") || "light";
  applyTheme(savedTheme);

  document.getElementById("theme-toggle").addEventListener("click", () => {
    const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    applyTheme(next);
  });

  async function apiGet(url) {
    const res = await fetch(url, { cache: "no-store" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
  }

  async function apiPost(url, payload) {
    const res = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Duru-CSRF": csrfToken,
      },
      body: JSON.stringify(payload || {}),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function renderTable(containerId, headers, rows) {
    const wrap = document.getElementById(containerId);
    wrap.replaceChildren();
    if (!rows.length) {
      wrap.appendChild(el("p", { class: "status-msg", text: "Kayıt yok." }));
      return;
    }
    const thead = el("thead", {}, [el("tr", {}, headers.map((h) => el("th", { text: h })))]);
    const tbody = el("tbody", {}, rows.map((cells) => el("tr", {}, cells.map((c) => (
      typeof c === "string" ? el("td", { text: c }) : el("td", {}, [c])
    )))));
    wrap.appendChild(el("table", {}, [thead, tbody]));
  }

  function renderTaskActions(task, showApprove) {
    const box = el("div", { class: "topbar-actions" });
    if (showApprove && task.status === "NEEDS_APPROVAL") {
      const btnApp = el("button", { class: "btn primary small", type: "button", text: "Onayla" });
      btnApp.addEventListener("click", async () => {
        await apiPost(`/api/tasks/${encodeURIComponent(task.task_id)}/approve`, {});
        await refreshAll();
      });
      box.appendChild(btnApp);
    }
    if (!["COMPLETED", "CANCELLED"].includes(task.status)) {
      const btnCancel = el("button", { class: "btn danger small", type: "button", text: "İptal" });
      btnCancel.addEventListener("click", async () => {
        await apiPost(`/api/tasks/${encodeURIComponent(task.task_id)}/cancel`, { reason: "Panelden iptal edildi." });
        await refreshAll();
      });
      box.appendChild(btnCancel);
    }
    return box;
  }

  function verificationText(verification) {
    if (!verification) return "—";
    return verification.checks.map((check) =>
      `${check.passed ? "Geçti" : "Kaldı"} · ${check.name} · ${check.detail}`
    ).join(" | ");
  }

  function renderPlans(plans) {
    const elapsed = (seconds) => seconds === null ? "—" : `${seconds} sn`;
    const rows = [];
    for (const plan of plans) {
      rows.push([
        `${plan.title} (${plan.task_id})`, "—", plan.status,
        `${plan.completed} / ${plan.children.length}`, "—", "—", "—",
        elapsed(plan.elapsed_seconds), "—", verificationText(plan.verification),
      ]);
      for (const child of plan.children) {
        rows.push([
          plan.task_id, `${child.title} (${child.task_id})`, child.status, "—",
          child.active_provider || (child.provider ? `${child.provider} (son)` : "—"),
          child.previous_providers.join(", ") || "—",
          child.handoffs.map((handoff) => `${handoff.category} · ${handoff.reason}`).join(" | ") || "—",
          elapsed(child.elapsed_seconds), String(child.retries), verificationText(child.verification),
        ]);
      }
    }
    renderTable("task-plans-list",
      ["Ana görev", "Alt görev", "Durum", "Tamamlanan", "Sağlayıcı", "Önceki sağlayıcılar",
        "Devir nedeni", "Geçen süre", "Yeniden deneme", "Doğrulama"], rows);
  }

  function renderPriorityEditor(providers) {
    const list = document.getElementById("priority-editor");
    list.replaceChildren();
    currentOrder = providers.map((p) => p.id);

    providers.forEach((p, idx) => {
      const label = `${idx + 1}. ${p.display_name} (${p.id}) — ${p.readiness}`;
      const upBtn = el("button", { class: "btn secondary small", type: "button", text: "Yukarı" });
      const downBtn = el("button", { class: "btn secondary small", type: "button", text: "Aşağı" });
      upBtn.disabled = idx === 0;
      downBtn.disabled = idx === providers.length - 1;

      upBtn.addEventListener("click", () => {
        const clone = [...providers];
        [clone[idx - 1], clone[idx]] = [clone[idx], clone[idx - 1]];
        renderPriorityEditor(clone);
      });
      downBtn.addEventListener("click", () => {
        const clone = [...providers];
        [clone[idx], clone[idx + 1]] = [clone[idx + 1], clone[idx]];
        renderPriorityEditor(clone);
      });

      list.appendChild(el("div", { class: "priority-item" }, [
        el("span", { text: label }),
        el("div", { class: "topbar-actions" }, [upBtn, downBtn]),
      ]));
    });
  }

  async function refreshAll() {
    const health = await apiGet("/api/health");
    csrfToken = health.csrf_token || "";
    const [ov, planData] = await Promise.all([apiGet("/api/overview"), apiGet("/api/task-plans")]);
    renderPlans(planData.plans);

    // 1. Genel Durum
    const stats = document.getElementById("overview-stats");
    stats.replaceChildren();
    for (const [lbl, val] of [
      ["Sistem", ov.summary.system_status],
      ["Toplam Görev", String(ov.summary.total)],
      ["Bekleyen", String(ov.summary.pending)],
      ["Aktif", String(ov.summary.active)],
      ["Tamamlanan / Biten", String(ov.summary.finished)],
    ]) {
      stats.appendChild(el("div", { class: "stat-box" }, [
        el("div", { class: "stat-val", text: val }),
        el("div", { class: "stat-lbl", text: lbl }),
      ]));
    }

    // 3, 4, 5. Görev Tabloları
    renderTable(
      "pending-tasks-list",
      ["ID", "Başlık", "Durum", "İşlem"],
      ov.pending_tasks.map((t) => [t.task_id, t.title, t.status, renderTaskActions(t, true)])
    );
    renderTable(
      "active-tasks-list",
      ["ID", "Başlık", "Durum", "Sağlayıcı", "İşlem"],
      ov.active_tasks.map((t) => [t.task_id, t.title, t.status, t.current_provider || "-", renderTaskActions(t, false)])
    );
    renderTable(
      "finished-tasks-list",
      ["ID", "Başlık", "Durum", "Sağlayıcı", "Hata"],
      ov.finished_tasks.map((t) => [t.task_id, t.title, t.status, t.current_provider || "-", t.last_error_message || "-"])
    );

    // 6. Sağlayıcı Durumları
    renderTable(
      "providers-status-list",
      ["Sıra", "Sağlayıcı", "Görev Hazırlığı", "Hazırlık Detayı", "Teknik Sağlık", "Sağlık Detayı", "İşlem"],
      ov.providers.map((p) => {
        let actionCell = "-";
        if (p.enabled && p.tos_verified) {
          const btn = el("button", { class: "btn secondary small", type: "button", text: "Kontrol Et" });
          btn.addEventListener("click", async () => {
            btn.disabled = true;
            try {
              await apiPost(`/api/providers/${encodeURIComponent(p.id)}/recheck`, {});
              await refreshAll();
            } finally {
              btn.disabled = false;
            }
          });
          actionCell = btn;
        }
        return [
          String(p.priority),
          `${p.display_name} (${p.id})`,
          p.can_accept_tasks ? `${p.readiness} (görev alabilir)` : `${p.readiness} (alamaz)`,
          p.readiness_detail,
          p.health_status,
          p.health_detail,
          actionCell,
        ];
      })
    );

    // 7. Sağlayıcı Önceliği
    renderPriorityEditor(ov.providers);

    // 8. Görev Devir Geçmişi
    renderTable(
      "handoffs-list",
      ["Görev", "Sürüm", "Önceki Sağlayıcı", "Neden", "Dosyalar"],
      ov.handoffs.map((h) => [
        h.task_id,
        `v${h.handoff_version}`,
        h.previous_provider,
        `${h.failure_category}: ${h.failure_reason || ""}`,
        (h.touched_files || []).join(", ") || "-",
      ])
    );

    // 9. Kota ve Bekleme Süreleri
    renderTable(
      "quotas-list",
      ["Sağlayıcı", "Maliyet", "Kota Bilgisi", "Bekleme (sn)"],
      ov.providers.map((p) => [
        p.display_name,
        p.cost_tier,
        p.quota_status || "Bilinmiyor",
        String(p.cooldown_remaining_seconds || 0),
      ])
    );

    // 10. Ortak Proje Hafızası
    const memRows = [];
    for (const [ws, entries] of Object.entries(ov.memory || {})) {
      for (const item of entries) {
        memRows.push([ws, item.task_id || "-", item.entry_type, JSON.stringify(item.content)]);
      }
    }
    renderTable("memory-view", ["Proje", "Görev", "Tür", "İçerik"], memRows);

    // 11. Denetim Kayıtları
    renderTable(
      "audit-list",
      ["Zaman", "Olay", "Görev", "Sağlayıcı", "Detay"],
      ov.audit_events.map((e) => [
        e.timestamp,
        e.event,
        e.task_id || "-",
        e.provider_id || "-",
        JSON.stringify(e.details || {}),
      ])
    );

    // 12. Sistem Ayarları
    const s = ov.settings || {};
    renderTable(
      "settings-view",
      ["Ayar", "Değer"],
      [
        ["Dashboard Adresi", `${s.dashboard_host}:${s.dashboard_port}`],
        ["MCP Adresi", `${s.mcp_host}:${s.mcp_port}`],
        ["Ücretli API İzni", String(s.allow_paid)],
        ["Auth Hata Politikası", String(s.auth_error_policy)],
        ["Maks Deneme / Handoff", `${s.max_total_attempts_per_task} / ${s.max_handoffs_per_task}`],
        ["NVIDIA Varsayılan Model", String(s.nvidia_model || "-")],
        ["NVIDIA Yedek Modeller", (s.nvidia_fallback_models || []).join(", ") || "-"],
        ["NVIDIA Zaman Aşımı / Retry / HTTP Retry / Araç Turu", `${s.nvidia_timeout_seconds || "-"}s / ${s.nvidia_max_retries ?? "-"} / ${s.nvidia_http_max_retries ?? "-"} / ${s.nvidia_max_tool_rounds || "-"}`],
        ["Korunan Yollar", (s.protected_paths || []).join(" | ")],
      ]
    );
  }

  document.getElementById("create-task-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const msg = document.getElementById("create-task-msg");
    msg.textContent = "Gönderiliyor...";
    try {
      const stepsRaw = document.getElementById("task-steps").value;
      const steps = stepsRaw.split(",").map((s) => s.trim()).filter(Boolean);
      const dedupe = document.getElementById("task-dedupe").value.trim() || null;
      const planText = document.getElementById("task-plan").value.trim();
      const plan = planText ? JSON.parse(planText) : undefined;
      const res = await apiPost("/api/tasks", {
        title: document.getElementById("task-title").value.trim(),
        workspace_path: document.getElementById("task-workspace").value.trim(),
        goal: document.getElementById("task-goal").value.trim(),
        planned_steps: steps,
        dedupe_key: dedupe,
        plan,
      });
      msg.textContent = `Oluşturuldu: ${res.task_id} (${res.status})`;
      document.getElementById("create-task-form").reset();
      await refreshAll();
    } catch (err) {
      msg.textContent = `Hata: ${err.message}`;
    }
  });

  document.getElementById("save-priority-btn").addEventListener("click", async () => {
    const msg = document.getElementById("priority-msg");
    msg.textContent = "Kaydediliyor...";
    try {
      await apiPost("/api/providers/priority", { ordered_ids: currentOrder });
      msg.textContent = "Öncelik sırası güncellendi.";
      await refreshAll();
    } catch (err) {
      msg.textContent = `Hata: ${err.message}`;
    }
  });

  document.getElementById("refresh-btn").addEventListener("click", () => {
    refreshAll().catch(console.error);
  });

  refreshAll().catch(console.error);
})();

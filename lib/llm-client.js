"use strict";

/** Cliente para chatear con un LLM local vía Ollama. No ejecuta nada del sistema. */

const { t } = require("./i18n");

const SEV_KEYS = ["critical", "high", "medium", "low", "info"];

function etiquetaSeveridad(severity) {
  const sv = (severity || "").toLowerCase();
  if (SEV_KEYS.includes(sv)) return t("lib.llm.sev." + sv);
  return severity || t("lib.llm.sev.unknown");
}

const PLATFORM_LABEL = {
  darwin: "macOS (darwin)",
  linux: "Linux",
  win32: "Windows (win32)",
};

/** Tipo de auditoría: el explícito del contexto, o el prefijo del id (IMG-/HOST-/NET-). */
function tipoDeAuditoria(finding, explicit) {
  const e = (explicit || "").toLowerCase();
  if (e === "image" || e === "host" || e === "network") return e;
  const id = (finding && finding.id) || "";
  if (/^IMG-/i.test(id)) return "image";
  if (/^NET-/i.test(id)) return "network";
  if (/^HOST-/i.test(id)) return "host";
  return "host";
}

/** ¿Es de otro dispositivo de la red? Se fía de `isLocalTarget` de audit-network; sin el campo, false. */
function esHallazgoRemoto(finding) {
  return Boolean(finding) && finding.isLocalTarget === false;
}

/** Reglas comunes a todos los turnos: tipo de auditoría, plataforma, soluciones válidas y anti-inyección. */
function bloqueDeReglas(auditType, platform, scan) {
  const s = scan || {};
  // Solo la red apunta a otro dispositivo: en host e imagen el flag se ignora aunque llegue.
  const remote = auditType === "network" && s.remote === true;
  const targetLabel = s.target || t("lib.llm.rules.defaultTarget");

  const lines = [
    t("lib.llm.rules.header"),
    t("lib.llm.rules.auditType", { type: auditType }),
  ];
  // Con target remoto no se anuncia la plataforma local: el modelo daría comandos de este equipo para otro dispositivo.
  if (remote) {
    lines.push(
      t("lib.llm.rules.remoteDevice", { target: targetLabel }),
      t("lib.llm.rules.remoteOs")
    );
  } else if (auditType === "host" || auditType === "network") {
    lines.push(t("lib.llm.rules.hostOs", { os: PLATFORM_LABEL[platform] || platform || t("lib.llm.unknownLower") }));
  }
  lines.push("");
  lines.push(t("lib.llm.rules.mandatory"));
  if (auditType === "image") {
    lines.push(
      ...t("lib.llm.rules.image").split("\n"),
    );
  } else if (auditType === "network" && remote) {
    lines.push(
      ...t("lib.llm.rules.networkRemote", { target: targetLabel }).split("\n"),
    );
  } else if (auditType === "network") {
    lines.push(
      ...t("lib.llm.rules.network").split("\n"),
    );
  } else {
    lines.push(t("lib.llm.rules.host.header"));
    if (platform === "darwin") {
      lines.push(t("lib.llm.rules.host.darwin"));
    } else if (platform === "linux") {
      lines.push(t("lib.llm.rules.host.linux"));
    } else if (platform === "win32") {
      lines.push(t("lib.llm.rules.host.win32"));
    } else {
      lines.push(t("lib.llm.rules.host.unknown"));
    }
  }
  lines.push(
      ...t("lib.llm.rules.reliability").split("\n"),
  );
  return lines;
}

/** System prompt del primer turno, con el hallazgo completo y la respuesta estructurada. */
function promptDeSistema(finding, context) {
  const f = finding || {};
  const ctx = context || {};
  const auditType = tipoDeAuditoria(f, ctx.auditType);
  const platform = ctx.platform;
  const remote = esHallazgoRemoto(f);
  const target = f.target || null;

  const title = f.title || t("lib.llm.untitled");
  const severity = etiquetaSeveridad(f.severity);
  const category = f.category || "general";
  const evidence = formatearCampo(f.evidence) || t("lib.llm.noEvidence");
  const fix = formatearCampo(f.fix) || t("lib.llm.noFix");

  let lineasRemoto;
  if (remote) {
    lineasRemoto = [
      t("lib.llm.remote.affected", { target: target || t("lib.llm.remote.otherDevice") }),
      t("lib.llm.remote.explain", { target: target || t("lib.llm.remote.localNetwork") }),
    ];
  } else {
    lineasRemoto = [];
  }
  // Las reglas van primero: así los dos prompts comparten prefijo y Ollama reaprovecha su evaluación.
  return [
    ...bloqueDeReglas(auditType, platform, { remote, target }),
    "",
    ...t("lib.llm.system.intro").split("\n"),
    t("lib.llm.finding.header"),
    t("lib.llm.finding.title", { title }),
    t("lib.llm.finding.severity", { severity }),
    t("lib.llm.finding.category", { category }),
    ...lineasRemoto,
    t("lib.llm.finding.evidence", { evidence }),
    t("lib.llm.finding.fix", { fix }),
    "================================",
  ].join("\n");
}

/** System prompt de los turnos siguientes: sin repetir el hallazgo (ya está en el historial), con las mismas reglas. */
function promptDeSeguimiento(finding, context) {
  const f = finding || {};
  const ctx = context || {};
  const auditType = tipoDeAuditoria(f, ctx.auditType);
  const platform = ctx.platform;
  const title = f.title || t("lib.llm.follow.untitled");
  const severity = etiquetaSeveridad(f.severity);
  const remote = esHallazgoRemoto(f);
  const target = f.target || null;

  let lineasRemoto;
  if (remote) {
    lineasRemoto = [
      t("lib.llm.follow.remote", { target: target || t("lib.llm.follow.scanned") }),
    ];
  } else {
    lineasRemoto = [];
  }
  return [
    ...bloqueDeReglas(auditType, platform, { remote, target }),
    "",
    ...t("lib.llm.follow.intro").split("\n"),
    t("lib.llm.follow.about", { title, severity }),
    // Lo de remoto se repite cada turno: va en el system prompt, no en el historial.
    ...lineasRemoto,
  ].join("\n");
}

/** Normaliza un campo del finding (string u objeto) a texto legible. */
function formatearCampo(value) {
  if (value == null) return "";
  if (typeof value === "string") return value;
  try {
    return JSON.stringify(value, null, 2);
  } catch (e) {
    return String(value);
  }
}

/** Envía la conversación a Ollama. Nunca lanza: el error sale como { ok:false, error }. */
async function conversarConLlm(opts) {
  const {
    ollamaUrl,
    model,
    timeoutMs = 120000,
    systemPrompt,
    messages = [],
    razona = false,
  } = opts || {};

  if (!ollamaUrl) {
    return { ok: false, error: t("lib.llm.err.noUrl") };
  }
  if (!model) {
    return { ok: false, error: t("lib.llm.err.noModel") };
  }

  const url = `${String(ollamaUrl).replace(/\/+$/, "")}/api/chat`;

  const fullMessages = [];
  if (systemPrompt) {
    fullMessages.push({ role: "system", content: systemPrompt });
  }
  // El historial llega del navegador: un 'system' del cliente sustituiría las reglas del servidor.
  for (const m of messages) {
    if (m && (m.role === "user" || m.role === "assistant") && typeof m.content === "string") {
      fullMessages.push({ role: m.role, content: m.content });
    }
  }

  const peticion = {
    model,
    messages: fullMessages,
    stream: false,
  };
  // Solo si consta que el modelo razona; si no, se deja su comportamiento por defecto.
  if (razona === true) {
    peticion.think = false;
  }
  const body = JSON.stringify(peticion);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
      signal: controller.signal,
    });

    if (!res.ok) {
      let detail = "";
      try {
        detail = await res.text();
      } catch (e) {
        /* ignorar */
      }
      let sufijo;
      if (detail) {
        sufijo = t("lib.llm.err.detail", { detail: recortar(detail, 500) });
      } else {
        sufijo = "";
      }
      return {
        ok: false,
        error: t("lib.llm.err.http", { status: res.status, statusText: res.statusText, suffix: sufijo }),
      };
    }

    let data;
    try {
      data = await res.json();
    } catch (e) {
      return { ok: false, error: t("lib.llm.err.badJson") };
    }

    const content =
      (data && data.message && data.message.content) ||
      (data && data.response) ||
      "";

    if (!content) {
      return { ok: false, error: t("lib.llm.err.empty") };
    }

    return { ok: true, content: String(content).trim(), tiempos: tiemposDeOllama(data) };
  } catch (err) {
    if (err && err.name === "AbortError") {
      return {
        ok: false,
        error: t("lib.llm.err.timeout", { secs: Math.round(timeoutMs / 1000) }),
      };
    }
    // Errores típicos de conexión: Ollama apagado, URL mal escrita…
    const msg = (err && err.message) || String(err);
    if (/ECONNREFUSED|fetch failed|ENOTFOUND|EAI_AGAIN/i.test(msg)) {
      return {
        ok: false,
        error: t("lib.llm.err.connect", { url: ollamaUrl, detail: msg }),
      };
    }
    return { ok: false, error: t("lib.llm.err.unexpectedQuery", { error: msg }) };
  } finally {
    clearTimeout(timer);
  }
}

/** Nanosegundos de Ollama a segundos con un decimal; null si falta. */
function aSegundos(ns) {
  if (typeof ns === "number" && isFinite(ns)) {
    return Math.round(ns / 1e8) / 10;
  }
  return null;
}

/** Cuenta de tokens de Ollama; null si falta. */
function aTokens(n) {
  if (typeof n === "number" && isFinite(n)) {
    return n;
  }
  return null;
}

/** Tiempos del turno según los contadores que devuelve /api/chat. */
function tiemposDeOllama(data) {
  const d = data || {};
  return {
    carga_s: aSegundos(d.load_duration),
    prompt_tok: aTokens(d.prompt_eval_count),
    prompt_s: aSegundos(d.prompt_eval_duration),
    gen_tok: aTokens(d.eval_count),
    gen_s: aSegundos(d.eval_duration),
  };
}

/** ¿El modelo razona? POST /api/show: "razona", "no-razona" o "desconocido". Nunca lanza. */
async function modeloRazona(opts) {
  const { ollamaUrl, model, timeoutMs = 5000 } = opts || {};
  if (!ollamaUrl || !model) {
    return "desconocido";
  }

  const base = String(ollamaUrl).replace(/\/+$/, "");
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetch(`${base}/api/show`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ model }),
      signal: controller.signal,
    });
    if (!res.ok) {
      return "desconocido";
    }
    const data = await res.json();
    // Sin capabilities no se puede saber.
    if (!data || !Array.isArray(data.capabilities)) {
      return "desconocido";
    }
    if (data.capabilities.includes("thinking")) {
      return "razona";
    }
    return "no-razona";
  } catch (err) {
    return "desconocido";
  } finally {
    clearTimeout(timer);
  }
}

/** Modelos instalados en Ollama (GET /api/tags). `kind` distingue el tipo de fallo para el mensaje. */
async function listarModelosOllama(opts) {
  const { ollamaUrl, timeoutMs = 5000 } = opts || {};

  if (!ollamaUrl) {
    return { ok: false, kind: "config", error: t("lib.llm.err.noUrl") };
  }

  const base = String(ollamaUrl).replace(/\/+$/, "");
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetch(`${base}/api/tags`, { signal: controller.signal });

    if (!res.ok) {
      return {
        ok: false,
        kind: "http",
        error: t("lib.llm.err.httpList", { status: res.status, statusText: res.statusText, url: `${base}/api/tags` }),
      };
    }

    let data;
    try {
      data = await res.json();
    } catch (e) {
      return { ok: false, kind: "parse", error: t("lib.llm.err.badList") };
    }

    let models;
    if (Array.isArray(data && data.models)) {
      models = data.models.map((m) => (m && m.name) || "").filter(Boolean);
    } else {
      models = [];
    }

    return { ok: true, models };
  } catch (err) {
    const msg = (err && err.message) || String(err);
    // Timeout y error de conexión son el mismo caso para el usuario: Ollama no responde.
    if ((err && err.name === "AbortError") || /ECONNREFUSED|fetch failed|ENOTFOUND|EAI_AGAIN/i.test(msg)) {
      return {
        ok: false,
        kind: "unreachable",
        error: t("lib.llm.err.connectServe", { url: base }),
      };
    }
    return { ok: false, kind: "unreachable", error: t("lib.llm.err.unexpectedContact", { error: msg }) };
  } finally {
    clearTimeout(timer);
  }
}

/** ¿Está instalado el modelo? 'unreachable' si Ollama no responde, 'missing' si no lo tiene.
 *  Acepta el nombre con y sin `:latest`, que es como lo registra `ollama pull`. */
async function comprobarModelo(opts) {
  const { ollamaUrl, model, timeoutMs } = opts || {};

  if (!model) {
    return { ok: false, kind: "config", error: t("lib.llm.err.noModel") };
  }

  const listed = await listarModelosOllama({ ollamaUrl, timeoutMs });
  if (!listed.ok) return listed; // servidor caído o URL mal: se propaga tal cual

  const wanted = String(model).trim().toLowerCase();
  const found = listed.models.some((m) => {
    const name = m.toLowerCase();
    return name === wanted || name === `${wanted}:latest` || name.replace(/:latest$/, "") === wanted;
  });

  if (!found) {
    let available;
    if (listed.models.length) {
      available = t("lib.llm.err.installed", { models: listed.models.join(", ") });
    } else {
      available = t("lib.llm.err.noneInstalled");
    }
    return {
      ok: false,
      kind: "missing",
      models: listed.models,
      error: t("lib.llm.err.missing", { model, available }),
    };
  }

  return { ok: true, models: listed.models };
}

/** Recorta un texto a `max` caracteres con elipsis. */
function recortar(str, max) {
  const s = String(str);
  if (s.length > max) {
    return s.slice(0, max) + "…";
  } else {
    return s;
  }
}

module.exports = {
  conversarConLlm,
  listarModelosOllama,
  comprobarModelo,
  modeloRazona,
  promptDeSistema,
  promptDeSeguimiento,
};

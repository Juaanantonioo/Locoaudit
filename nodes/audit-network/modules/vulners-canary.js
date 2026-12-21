"use strict";

const { t } = require("../../../lib/i18n");

// Decide si vulners.com respondió: un puerto sin <script id="vulners"> puede ser "sin CVE" o "no se pudo preguntar".
// Si cualquier puerto trae ese nodo, la API respondió. No hay sonda propia: exigiría suplantar el User-Agent de vulners.nse.

// Solo `ok-inferred` permite leer un puerto como limpio; con los demás, los puertos con versión quedan sin comprobar.
// Getters: el texto se resuelve al leerlo, con el idioma activo en ese momento.
const CANARY_DETAIL = {
  get "ok-inferred"() { return t("network.canary.okInferred"); },
  get "unconfirmed"() { return t("network.canary.unconfirmed"); },
  get "not-needed"() { return t("network.canary.notNeeded"); },
  get "not-run"() { return t("network.canary.notRun"); },
};

function canarioCorrecto(state) {
  return state === "ok-inferred";
}

// El script no emite ese nodo si no recibió respuesta.
function deducirDelEscaneo(ports) {
  return (ports || []).some((p) =>
    ((p && p.nse) || []).some((s) => s && s.id === "vulners")
  );
}

function algunoConVersion(ports, hasVersion) {
  return (ports || []).some((p) => hasVersion(p));
}

// Devuelve { state, detail, probed, evidence }; probed siempre es false porque LoCoAudit no consulta a terceros.
function ejecutarCanario(ports, opts = {}) {
  const { hasVersion, nseEnabled = true } = opts;

  if (!nseEnabled) {
    return { state: "not-run", detail: CANARY_DETAIL["not-run"], probed: false, evidence: null };
  }

  if (deducirDelEscaneo(ports)) {
    return {
      state: "ok-inferred",
      detail: CANARY_DETAIL["ok-inferred"],
      probed: false,
      evidence: t("network.canary.evidence.ok"),
    };
  }

  // Sin ningún puerto con versión no hay nada que afirmar ni que desmentir.
  if (typeof hasVersion === "function" && !algunoConVersion(ports, hasVersion)) {
    return {
      state: "not-needed", detail: CANARY_DETAIL["not-needed"], probed: false, evidence: null,
    };
  }

  // Caso ambiguo: lo conservador es dejar los puertos con versión sin comprobar.
  return {
    state: "unconfirmed",
    detail: CANARY_DETAIL.unconfirmed,
    probed: false,
    evidence: t("network.canary.evidence.none"),
  };
}

module.exports = {
  ejecutarCanario,
  deducirDelEscaneo,
  canarioCorrecto,
  CANARY_DETAIL,
};

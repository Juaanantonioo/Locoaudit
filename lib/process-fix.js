"use strict";

/** Fix concreto a partir del nombre de proceso o imagen. Lo usan los tres nodos: puertos con
 *  proceso conocido, servicios peligrosos del inventario y contenedores por nombre de imagen. */

const { comandoDesinstalar, nombreGestor } = require("./pkg-manager");
const { t } = require("./i18n");

/** Nombre canónico en minúsculas: "/usr/sbin/sshd" → "sshd"; "nginx: master process" → "nginx". */
function normalizarNombre(raw) {
  if (!raw || typeof raw !== "string") return "";
  return raw
    .split(/[/\\]/).pop()        // basename (quita ruta)
    .split(/[\s:]/)[0]           // primer token (quita " master process", ":8.0", etc.)
    .toLowerCase()
    .replace(/\.exe$/i, "")      // quita .exe en Windows
    .replace(/\d+$/, "")         // quita sufijo numérico (python3 → python)
    .trim();
}

/** Deshabilita el .service y, si existe, su .socket (si no, la activación por socket reabre el puerto).
 *  Dos órdenes separadas: algunas versiones de systemd rechazan la orden entera si falta el .socket. */
function desactivarSystemd(unit) {
  return `sudo systemctl disable --now ${unit}.service && { sudo systemctl disable --now ${unit}.socket 2>/dev/null || true; }`;
}

/** Nombre de la unidad systemd según la distribución. Con gestor desconocido, el de Debian y una nota con el otro. */
const UNIT_NAMES = {
  ssh:    { apt: "ssh",     other: "sshd" },
  apache: { apt: "apache2", other: "httpd" },
  smb:    { apt: "smbd",    other: "smb" },
  redis:  { apt: "redis-server", other: "redis" },
};
function unidadDe(kind, mgr) {
  const u = UNIT_NAMES[kind];
  if (mgr === "apt") return { unit: u.apt, note: "" };
  if (mgr) return { unit: u.other, note: "" };
  return { unit: u.apt, note: t("lib.processFix.unitNote", { other: u.other }) };
}

const FIXES = {
  sshd: (p, m) => {
    if (p === "win32") return t("lib.processFix.sshd.win32");
    if (p === "darwin") return t("lib.processFix.sshd.darwin");
    const { unit, note } = unidadDe("ssh", m);
    return desactivarSystemd(unit) + note;
  },

  ssh: (p, m) => FIXES.sshd(p, m),   // nombre de servicio del catálogo de puertos

  vsftpd: (p) => {
    if (p === "win32") {
      return t("lib.processFix.vsftpd.win32");
    } else if (p === "darwin") {
      // macOS ya no trae servidor FTP: se da el comando para ver el label real y la acción en prosa.
      return t("lib.processFix.vsftpd.darwin");
    } else {
      return desactivarSystemd("vsftpd");
    }
  },
  ftpd:       (p) => FIXES.vsftpd(p),
  ftp:        (p) => FIXES.vsftpd(p),   // nombre de servicio del catálogo de puertos
  proftpd:    (p) => {
    if (p === "linux") {
      return desactivarSystemd("proftpd");
    } else {
      return FIXES.vsftpd(p);
    }
  },
  "pure-ftpd": (p) => {
    if (p === "linux") {
      return desactivarSystemd("pure-ftpd");
    } else {
      return FIXES.vsftpd(p);
    }
  },

  telnetd: (p, m) => {
    if (p === "win32") {
      // Windows ya no incluye servidor telnet: si el 23 está abierto, es de un programa aparte.
      return t("lib.processFix.telnetd.win32");
    } else if (p === "darwin") {
      // Igual que FTP: telnetd tampoco viene ya en el sistema base.
      return t("lib.processFix.telnetd.darwin");
    } else {
      // En Debian telnetd va por inetd y no tiene unidad: lo que cierra el puerto es desinstalarlo.
      let paquete;
      if (m === "dnf" || m === "yum") {
        paquete = "telnet-server";
      } else {
        paquete = "telnetd";
      }
      return (comandoDesinstalar(m, paquete) ||
             t("lib.processFix.telnetd.noManager")) +
            t("lib.processFix.telnetd.tail");
    }
  },

  mysqld: (p) => {
    if (p === "win32") {
      return t("lib.processFix.mysqld.win32");
    } else if (p === "darwin") {
      return t("lib.processFix.mysqld.darwin");
    } else {
      // La ruta del fichero depende de la distribución: se da la orden que la muestra.
      return t("lib.processFix.mysqld.linux");
    }
  },
  mysql:    (p) => FIXES.mysqld(p),
  mariadbd: (p) => {
    if (p === "win32") {
      return t("lib.processFix.mariadbd.win32");
    } else if (p === "darwin") {
      return t("lib.processFix.mariadbd.darwin");
    } else {
      return t("lib.processFix.mariadbd.linux");
    }
  },
  mariadb: (p) => FIXES.mariadbd(p),

  postgres: (p) => {
    if (p === "win32") {
      return t("lib.processFix.postgres.win32");
    } else if (p === "darwin") {
      return t("lib.processFix.postgres.darwin");
    } else {
      return t("lib.processFix.postgres.linux");
    }
  },
  postgresql: (p) => FIXES.postgres(p),

  "redis-server": (p, m) => {
    if (p === "win32") return t("lib.processFix.redis.win32");
    if (p === "darwin") return t("lib.processFix.redis.darwin");
    const { unit, note } = unidadDe("redis", m);
    return t("lib.processFix.redis.linux", { unit, note });
  },
  redis: (p, m) => FIXES["redis-server"](p, m),

  mongod: (p) => {
    if (p === "win32") {
      return t("lib.processFix.mongod.win32");
    } else if (p === "darwin") {
      return t("lib.processFix.mongod.darwin");
    } else {
      return t("lib.processFix.mongod.linux");
    }
  },
  mongodb: (p) => FIXES.mongod(p),
  mongo:   (p) => FIXES.mongod(p),

  nginx: (p) => {
    if (p === "win32") {
      return t("lib.processFix.nginx.win32");
    } else if (p === "darwin") {
      return t("lib.processFix.nginx.darwin");
    } else {
      return t("lib.processFix.nginx.linux", { cmd: desactivarSystemd("nginx") });
    }
  },
  apache: (p, m) => {
    if (p === "darwin") return "sudo apachectl stop && sudo launchctl disable system/org.apache.httpd";
    if (p === "win32") return "net stop Apache2.4";
    const { unit, note } = unidadDe("apache", m);
    return desactivarSystemd(unit) + note;
  },
  apache2: (p, m) => FIXES.apache(p, m),
  httpd:   (p, m) => FIXES.apache(p, m),

  node:    () => t("lib.processFix.node"),
  python:  () => t("lib.processFix.python"),
  ruby:    () => t("lib.processFix.ruby"),
  java:    () => t("lib.processFix.java"),

  vnc: (p) => {
    if (p === "darwin") {
      return t("lib.processFix.vnc.darwin");
    } else if (p === "win32") {
      return t("lib.processFix.vnc.win32");
    } else {
      // No hay unidad VNC estándar: se da el listado y el disable va en prosa.
      return t("lib.processFix.vnc.linux");
    }
  },
  rdp: (p) => {
    if (p === "win32") {
      return t("lib.processFix.rdp.win32");
    } else if (p === "darwin") {
      return t("lib.processFix.rdp.darwin");
    } else {
      return desactivarSystemd("xrdp");
    }
  },

  smbd: (p, m) => {
    // En macOS smbd está protegido por SIP: la vía soportada es Ajustes.
    if (p === "darwin") return t("lib.processFix.smbd.darwin");
    if (p === "win32") return t("lib.processFix.smbd.win32");
    const { unit, note } = unidadDe("smb", m);
    return desactivarSystemd(unit) + note;
  },
  samba: (p, m) => FIXES.smbd(p, m),

  elasticsearch: () => t("lib.processFix.elasticsearch"),

  rabbitmq: (p) => {
    if (p === "win32") {
      return t("lib.processFix.rabbitmq.win32");
    } else {
      return t("lib.processFix.rabbitmq.linux");
    }
  },

  registry: () => t("lib.processFix.registry"),

  jupyter: () => t("lib.processFix.jupyter"),

  // CUPS necesita también el .socket y el .path: si no, systemd lo relanza a demanda.
  cupsd: (p) => {
    if (p === "darwin") {
      return t("lib.processFix.cupsd.darwin");
    } else if (p === "win32") {
      return t("lib.processFix.cupsd.win32");
    } else {
      return desactivarSystemd("cups") + "\n" + t("lib.processFix.cupsPathNote");
    }
  },
  cups: (p) => FIXES.cupsd(p),

  // Protocolos sin cifrar: el fix es desinstalarlos.
  telnet:       (p, m) => solucionDesinstalar("telnet", p, m),
  "rsh-server": (p, m) => solucionDesinstalar("rsh-server", p, m),
  "rsh-client": (p, m) => solucionDesinstalar("rsh-client", p, m),
  rlogin:       (p, m) => solucionDesinstalar("rsh-client", p, m),
  tftpd:        (p, m) => solucionDesinstalar("tftpd", p, m),
  "tftpd-hpa":  (p, m) => solucionDesinstalar("tftpd-hpa", p, m),
  nis:          (p, m) => solucionDesinstalar("nis", p, m),
  "yp-tools":   (p, m) => solucionDesinstalar("yp-tools", p, m),
  talk:         (p, m) => solucionDesinstalar("talk", p, m),
  ntalk:        (p, m) => solucionDesinstalar("ntalk", p, m),
};

/** Fix de desinstalación de un paquete heredado inseguro. */
function solucionDesinstalar(pkg, platform, pkgManager) {
  // Con el gestor real; sin él, prosa en vez de un comando inventado.
  const cmd = comandoDesinstalar(pkgManager, pkg);
  if (cmd) {
    return t("lib.processFix.uninstall.cmd", { cmd });
  }
  return t("lib.processFix.uninstall.prose", { pkg, manager: nombreGestor(pkgManager) });
}

/** Servicios que, instalados en el host, generan un finding. Valor: severidad. */
const DANGEROUS_SERVICES = new Map([
  ["vsftpd",      "high"],
  ["ftpd",        "high"],
  ["proftpd",     "high"],
  ["pure-ftpd",   "high"],
  ["telnetd",     "high"],
  ["telnet",      "medium"],
  ["rsh-server",  "high"],
  ["rsh-client",  "medium"],
  ["rlogin",      "high"],
  ["tftpd",       "high"],
  ["tftpd-hpa",   "high"],
  ["nis",         "medium"],
  ["yp-tools",    "medium"],
  ["talk",        "medium"],
  ["ntalk",       "medium"],
]);

/** Procesos cuyo fix limita la exposición (bind, auth, TLS) en vez de detenerlos: el puerto no se cierra. */
const LIMIT_ONLY = new Set([
  "mysqld", "mysql", "mariadbd", "mariadb",
  "postgres", "postgresql",
  "redis-server", "redis",
  "mongod", "mongodb", "mongo",
  "elasticsearch", "rabbitmq", "registry", "jupyter",
  "node", "python", "ruby", "java",
]);

/** ¿El fix de este proceso lo detiene o solo limita su exposición? null si no hay fix conocido. */
function tipoDeSolucion(rawName) {
  const name = normalizarNombre(rawName);
  if (!name || !FIXES[name]) return null;
  if (LIMIT_ONLY.has(name)) {
    return "limit";
  } else {
    return "stop";
  }
}

/** Servicios del propio SO que no se deben matar (launchd los relanza y se rompen funciones del sistema).
 *  Clave: nombre normalizado; ojo, lsof trunca a "ControlCe". Campos: label, what, soft (vía soportada), warn. */
const SYSTEM_SERVICES = {
  darwin: {
    controlce: {
      get label() { return t("lib.processFix.sys.darwin.controlce.label"); },
      get what() { return t("lib.processFix.sys.darwin.controlce.what"); },
      get soft() { return t("lib.processFix.sys.darwin.controlce.soft"); },
      get warn() { return t("lib.processFix.sys.darwin.controlce.warn"); },
    },
    controlcenter: { alias: "controlce" },
    rapportd: {
      get label() { return t("lib.processFix.sys.darwin.rapportd.label"); },
      get what() { return t("lib.processFix.sys.darwin.rapportd.what"); },
      get soft() { return t("lib.processFix.sys.darwin.rapportd.soft"); },
      get warn() { return t("lib.processFix.sys.darwin.rapportd.warn"); },
    },
    sharingd: {
      get label() { return t("lib.processFix.sys.darwin.sharingd.label"); },
      get what() { return t("lib.processFix.sys.darwin.sharingd.what"); },
      get soft() { return t("lib.processFix.sys.darwin.sharingd.soft"); },
      get warn() { return t("lib.processFix.sys.darwin.sharingd.warn"); },
    },
    mdnsresponder: {
      get label() { return t("lib.processFix.sys.darwin.mdnsresponder.label"); },
      get what() { return t("lib.processFix.sys.darwin.mdnsresponder.what"); },
      get soft() { return t("lib.processFix.sys.darwin.mdnsresponder.soft"); },
      get warn() { return t("lib.processFix.sys.darwin.mdnsresponder.warn"); },
    },
    cupsd: {
      get label() { return t("lib.processFix.sys.darwin.cupsd.label"); },
      get what() { return t("lib.processFix.sys.darwin.cupsd.what"); },
      get soft() { return t("lib.processFix.sys.darwin.cupsd.soft"); },
      get warn() { return t("lib.processFix.sys.darwin.cupsd.warn"); },
    },
    smbd: {
      get label() { return t("lib.processFix.sys.darwin.smbd.label"); },
      get what() { return t("lib.processFix.sys.darwin.smbd.what"); },
      get soft() { return t("lib.processFix.sys.darwin.smbd.soft"); },
      get warn() { return t("lib.processFix.sys.darwin.smbd.warn"); },
    },
    sshd: {
      get label() { return t("lib.processFix.sys.darwin.sshd.label"); },
      get what() { return t("lib.processFix.sys.darwin.sshd.what"); },
      get soft() { return t("lib.processFix.sys.darwin.sshd.soft"); },
      get warn() { return t("lib.processFix.sys.darwin.sshd.warn"); },
    },
    screensharing: {
      get label() { return t("lib.processFix.sys.darwin.screensharing.label"); },
      get what() { return t("lib.processFix.sys.darwin.screensharing.what"); },
      get soft() { return t("lib.processFix.sys.darwin.screensharing.soft"); },
      get warn() { return t("lib.processFix.sys.darwin.screensharing.warn"); },
    },
    screensharingd: { alias: "screensharing" },
    ardagent:       { alias: "screensharing" },
  },
  linux: {
    "systemd-resolve": {
      get label() { return t("lib.processFix.sys.linux.systemd-resolve.label"); },
      get what() { return t("lib.processFix.sys.linux.systemd-resolve.what"); },
      get soft() { return t("lib.processFix.sys.linux.systemd-resolve.soft"); },
      get warn() { return t("lib.processFix.sys.linux.systemd-resolve.warn"); },
    },
    resolved: { alias: "systemd-resolve" },
    "avahi-daemon": {
      get label() { return t("lib.processFix.sys.linux.avahi-daemon.label"); },
      get what() { return t("lib.processFix.sys.linux.avahi-daemon.what"); },
      get soft() { return t("lib.processFix.sys.linux.avahi-daemon.soft", { cmd: desactivarSystemd("avahi-daemon") }); },
      get warn() { return t("lib.processFix.sys.linux.avahi-daemon.warn"); },
    },
    avahi: { alias: "avahi-daemon" },
    cupsd: {
      get label() { return t("lib.processFix.sys.linux.cupsd.label"); },
      get what() { return t("lib.processFix.sys.linux.cupsd.what"); },
      get soft() { return t("lib.processFix.sys.linux.cupsd.soft", { cmd: desactivarSystemd("cups") }); },
      get warn() { return t("lib.processFix.sys.linux.cupsd.warn"); },
    },
    cups: { alias: "cupsd" },
  },
  win32: {
    svchost: {
      get label() { return t("lib.processFix.sys.win32.svchost.label"); },
      get what() { return t("lib.processFix.sys.win32.svchost.what"); },
      get soft() { return t("lib.processFix.sys.win32.svchost.soft"); },
      get warn() { return t("lib.processFix.sys.win32.svchost.warn"); },
    },
    system: {
      get label() { return t("lib.processFix.sys.win32.system.label"); },
      get what() { return t("lib.processFix.sys.win32.system.what"); },
      get soft() { return t("lib.processFix.sys.win32.system.soft"); },
      get warn() { return t("lib.processFix.sys.win32.system.warn"); },
    },
    spoolsv: {
      get label() { return t("lib.processFix.sys.win32.spoolsv.label"); },
      get what() { return t("lib.processFix.sys.win32.spoolsv.what"); },
      get soft() { return t("lib.processFix.sys.win32.spoolsv.soft"); },
      get warn() { return t("lib.processFix.sys.win32.spoolsv.warn"); },
    },
  },
};

/** Fix concreto de un proceso o imagen conocidos, o null si no hay mapeo. */
function solucionProceso(rawName, platform, pkgManager) {
  const name = normalizarNombre(rawName);
  if (!name) return null;
  const plat = platform || process.platform;
  const fn = FIXES[name];
  if (fn) {
    return fn(plat, pkgManager || null);
  } else {
    return null;
  }
}

/** Ficha del servicio si el proceso es del propio SO, o null. Se consulta antes que solucionProceso. */
function servicioDeSistema(rawName, platform) {
  const name = normalizarNombre(rawName);
  if (!name) return null;
  const table = SYSTEM_SERVICES[platform || process.platform];
  if (!table) return null;

  const resolverAlias = (e) => {
    if (e && e.alias) {
      return table[e.alias] || null;
    } else {
      return e || null;
    }
  };

  if (table[name]) return resolverAlias(table[name]);

  // lsof trunca COMMAND a 9 caracteres: se acepta como prefijo si apunta a una sola ficha.
  if (name.length < 5) return null;
  const hits = [];
  for (const k of Object.keys(table)) {
    if (!k.startsWith(name)) continue;
    const target = resolverAlias(table[k]);
    if (target && !hits.includes(target)) hits.push(target);
  }
  if (hits.length === 1) {
    return hits[0];
  } else {
    return null;
  }
}

module.exports = {
  solucionProceso,
  unidadDe,
  tipoDeSolucion,
  servicioDeSistema,
  desactivarSystemd,
  normalizarNombre,
  DANGEROUS_SERVICES,
  SYSTEM_SERVICES,
};

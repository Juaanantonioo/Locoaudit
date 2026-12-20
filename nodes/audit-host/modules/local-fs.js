"use strict";

/** Red y nube quedan fuera de ámbito; se detectan por sistema de ficheros, nunca por el nombre de la carpeta. */

const { execSync, execFileSync } = require("child_process");
const { t } = require("../../../lib/i18n");

/** Tipos remotos en Linux (stat -f -c %T). "fuseblk" no entra: es ntfs-3g, disco local. */
const LINUX_REMOTE = new Set([
  "nfs", "nfs4", "cifs", "smb", "smb2", "smbfs", "afs", "webdav", "davfs", "sshfs", "9p",
]);

/** Tipos remotos en macOS (columna de tipo de `mount`). */
const DARWIN_REMOTE = new Set([
  "smbfs", "nfs", "afpfs", "webdav", "ftp", "macfuse", "osxfuse", "dfsfuse_dfs",
]);

const EXEC_OPTS = { timeout: 5000, stdio: ["ignore", "pipe", "ignore"] };

function ejecutarShell(cmd) {
  return execSync(cmd, EXEC_OPTS).toString().trim();
}

/** Sin shell: el nombre de la carpeta es externo. Sin "--" porque las rutas son absolutas y el xattr de macOS no lo garantiza. */
function ejecutarComando(file, args) {
  return execFileSync(file, args, EXEC_OPTS).toString().trim();
}

/** Linux: el tipo de sistema de ficheros lo da stat, sin parsear /proc/mounts. */
function clasificarLinux(dir) {
  const type = ejecutarComando("stat", ["-f", "-c", "%T", dir]).toLowerCase();
  if (type.startsWith("fuse.") || LINUX_REMOTE.has(type)) {
    return { local: false, kind: "network", detail: t("host.localFs.fsType", { type }) };
  }
  return { local: true, kind: "local", detail: t("host.localFs.fsType", { type }) };
}

/** macOS: los montajes de red salen en `mount`; la nube sincronizada se reconoce por su xattr file-provider. */
function clasificarMac(dir) {
  try {
    const attrs = ejecutarComando("xattr", [dir]);
    if (/com\.apple\.file-provider-domain-id/.test(attrs)) {
      return { local: false, kind: "cloud", detail: t("host.localFs.fileProvider") };
    }
  } catch (_) { /* sin xattr legibles: se sigue con el montaje */ }

  const mountPoint = ejecutarComando("df", ["-P", dir]).split("\n").pop().split(/\s+/).slice(5).join(" ");
  const mounts = ejecutarShell("mount");
  for (const line of mounts.split("\n")) {
    // "<origen> on <punto> (<tipo>, <opciones…>)"
    const m = line.match(/^(.*) on (.*) \(([^,)]+)/);
    if (!m) continue;
    if (m[2] === mountPoint) {
      const type = m[3].trim().toLowerCase();
      if (DARWIN_REMOTE.has(type)) {
        return { local: false, kind: "network", detail: t("host.localFs.mount", { type }) };
      }
      return { local: true, kind: "local", detail: t("host.localFs.mount", { type }) };
    }
  }
  return { local: true, kind: "local", detail: t("host.localFs.mountUnknown") };
}

/** Windows: DriveType 4 = unidad de red (Win32_LogicalDisk). */
function clasificarWindows(dir) {
  const drive = (dir.match(/^([A-Za-z]:)/) || [])[1];
  if (!drive) return { local: true, kind: "unknown", detail: t("host.localFs.noDriveLetter") };
  const out = ejecutarShell(
    `powershell -NoProfile -Command "(Get-CimInstance Win32_LogicalDisk -Filter \\"DeviceID='${drive}'\\").DriveType"`
  );
  if (out.trim() === "4") {
    return { local: false, kind: "network", detail: t("host.localFs.networkDrive") };
  }
  return { local: true, kind: "local", detail: `DriveType ${out.trim() || "?"}` };
}

/** Nunca lanza: si la sonda falla, 'unknown' con local:true para no dejar software sin auditar. */
function clasificarCarpeta(dir) {
  try {
    if (process.platform === "linux")  return clasificarLinux(dir);
    if (process.platform === "darwin") return clasificarMac(dir);
    if (process.platform === "win32")  return clasificarWindows(dir);
    return { local: true, kind: "unknown", detail: t("host.localFs.platformNoProbe", { platform: process.platform }) };
  } catch (err) {
    return { local: true, kind: "unknown", detail: t("host.localFs.undetermined", { error: (err && err.message) || err }) };
  }
}

module.exports = { clasificarCarpeta, LINUX_REMOTE, DARWIN_REMOTE };

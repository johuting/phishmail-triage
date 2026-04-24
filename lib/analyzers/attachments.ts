import { createHash } from 'node:crypto';

import type { ParsedAttachment } from '@/lib/types/email';

import type { VirusTotalClient, VirusTotalVerdict } from '@/lib/reputation/virustotal';

/**
 * Attachment analyser. Operates on hashes and headers only — attachment
 * content is never uploaded to a third party. VirusTotal is queried via
 * `/files/{sha256}` (hash lookup only).
 *
 * ARCHITECTURE.md §6.5 + §7.2.
 */

export interface AttachmentHashes {
  md5: string;
  sha1: string;
  sha256: string;
}

export interface AttachmentMagic {
  /** Best-guess format derived from the first ~8 bytes. Null when too-short. */
  detectedFormat: DetectedFormat | null;
  /**
   * True when the filename extension is consistent with the magic-sniffed
   * format. False is the high-value signal: a `.pdf` that is really PE,
   * a `.jpg` that is really a ZIP, etc. — classic extension spoofing.
   */
  extensionMatchesMagic: boolean;
}

export type DetectedFormat =
  | 'pe-executable'
  | 'elf-executable'
  | 'pdf'
  | 'zip'
  | 'ole-compound'
  | '7z'
  | 'rar'
  | 'gzip'
  | 'lnk'
  | 'unknown';

export interface AttachmentResult {
  filename: string | null;
  declaredContentType: string;
  size: number;
  hashes: AttachmentHashes;
  magic: AttachmentMagic;
  /** True when the filename extension is in the danger list. */
  dangerousType: boolean;
  /** Specific danger-category string when {@link dangerousType} is true. */
  dangerCategory: string | null;
  /** True for .docm/.xlsm/.pptm, and for .doc/.xls/.ppt with OLE magic. */
  macroRisk: boolean;
  /** True when the file is a zip with general-purpose bit 0 set on its first entry. */
  passwordProtectedArchive: boolean;
  /** VT verdict; present only when {@link enrichWithVirusTotal} was called. */
  virustotal?: VirusTotalVerdict;
}

// ---------------------------------------------------------------------------
// Danger lists
// ---------------------------------------------------------------------------

/**
 * Extensions that execute on open or are common malware droppers. Source:
 * Microsoft's "Level 1" and "Level 2" attachment block lists, plus
 * additions from US-CERT phishing guidance.
 */
const DANGEROUS_EXTENSIONS: Record<string, string> = {
  exe: 'windows-executable',
  scr: 'windows-executable',
  com: 'windows-executable',
  pif: 'windows-executable',
  bat: 'script',
  cmd: 'script',
  ps1: 'script',
  vbs: 'script',
  vbe: 'script',
  js: 'script',
  jse: 'script',
  wsf: 'script',
  wsh: 'script',
  hta: 'script',
  msi: 'installer',
  msix: 'installer',
  lnk: 'shortcut',
  iso: 'disk-image',
  img: 'disk-image',
  vhd: 'disk-image',
  vhdx: 'disk-image',
  '7z': 'archive',
  rar: 'archive',
  cab: 'archive',
  dll: 'library',
  sys: 'driver',
  cpl: 'library',
};

const MACRO_EXTENSIONS = new Set(['docm', 'xlsm', 'pptm', 'dotm', 'xltm', 'potm']);
const LEGACY_OFFICE_EXTENSIONS = new Set(['doc', 'xls', 'ppt', 'dot', 'xlt', 'pot']);

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Pure, synchronous analysis of a single parsed attachment. No network.
 */
export function analyseAttachment(att: ParsedAttachment): AttachmentResult {
  const hashes = computeHashes(att.content);
  const extension = extensionOf(att.filename);
  const detectedFormat = detectFormat(att.content);
  const declaredContentType = (att.contentType ?? 'application/octet-stream').toLowerCase();

  const dangerCategory = extension ? (DANGEROUS_EXTENSIONS[extension] ?? null) : null;
  const dangerousType = dangerCategory !== null;

  const macroRisk = isMacroBearing(extension, detectedFormat);
  const passwordProtectedArchive = isEncryptedZip(att.content);

  return {
    filename: att.filename,
    declaredContentType,
    size: att.size || att.content.length,
    hashes,
    magic: {
      detectedFormat,
      extensionMatchesMagic: extensionConsistentWithMagic(extension, detectedFormat),
    },
    dangerousType,
    dangerCategory,
    macroRisk,
    passwordProtectedArchive,
  };
}

/**
 * Enrich an {@link AttachmentResult} with VirusTotal /files/{sha256}. Safe
 * to call after {@link analyseAttachment}. The returned object has a
 * `virustotal` field populated (possibly with `disabled: true`).
 */
export async function enrichWithVirusTotal(
  result: AttachmentResult,
  client: VirusTotalClient,
): Promise<AttachmentResult> {
  const virustotal = await client.lookupFileHash(result.hashes.sha256);
  return { ...result, virustotal };
}

// ---------------------------------------------------------------------------
// Hashing
// ---------------------------------------------------------------------------

function computeHashes(buf: Buffer): AttachmentHashes {
  return {
    md5: createHash('md5').update(buf).digest('hex'),
    sha1: createHash('sha1').update(buf).digest('hex'),
    sha256: createHash('sha256').update(buf).digest('hex'),
  };
}

// ---------------------------------------------------------------------------
// Magic-number sniffing
// ---------------------------------------------------------------------------

function detectFormat(buf: Buffer): DetectedFormat | null {
  if (buf.length < 2) return null;

  const b = buf;

  // PE: "MZ"
  if (b[0] === 0x4d && b[1] === 0x5a) return 'pe-executable';

  // ELF: 7F 45 4C 46
  if (b.length >= 4 && b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46) {
    return 'elf-executable';
  }

  // PDF: 25 50 44 46
  if (b.length >= 4 && b[0] === 0x25 && b[1] === 0x50 && b[2] === 0x44 && b[3] === 0x46) {
    return 'pdf';
  }

  // ZIP (incl. .docx/.xlsx/.pptx/.apk/.jar): 50 4B 03 04
  if (b.length >= 4 && b[0] === 0x50 && b[1] === 0x4b && b[2] === 0x03 && b[3] === 0x04) {
    return 'zip';
  }

  // OLE Compound File Binary (old Office, .msi, .msg): D0 CF 11 E0 A1 B1 1A E1
  if (
    b.length >= 8 &&
    b[0] === 0xd0 &&
    b[1] === 0xcf &&
    b[2] === 0x11 &&
    b[3] === 0xe0 &&
    b[4] === 0xa1 &&
    b[5] === 0xb1 &&
    b[6] === 0x1a &&
    b[7] === 0xe1
  ) {
    return 'ole-compound';
  }

  // 7z: 37 7A BC AF 27 1C
  if (
    b.length >= 6 &&
    b[0] === 0x37 &&
    b[1] === 0x7a &&
    b[2] === 0xbc &&
    b[3] === 0xaf &&
    b[4] === 0x27 &&
    b[5] === 0x1c
  ) {
    return '7z';
  }

  // RAR 4.x: 52 61 72 21 1A 07 00
  if (
    b.length >= 7 &&
    b[0] === 0x52 &&
    b[1] === 0x61 &&
    b[2] === 0x72 &&
    b[3] === 0x21 &&
    b[4] === 0x1a &&
    b[5] === 0x07
  ) {
    return 'rar';
  }

  // GZIP: 1F 8B
  if (b[0] === 0x1f && b[1] === 0x8b) return 'gzip';

  // Windows LNK (shell link): 4C 00 00 00 01 14 02 00
  if (
    b.length >= 4 &&
    b[0] === 0x4c &&
    b[1] === 0x00 &&
    b[2] === 0x00 &&
    b[3] === 0x00
  ) {
    return 'lnk';
  }

  return 'unknown';
}

// ---------------------------------------------------------------------------
// Consistency checks
// ---------------------------------------------------------------------------

/**
 * Which extensions are "consistent" with which magic-sniffed formats. Any
 * extension not in this map is treated as permissive (extension-matches-
 * magic = true), so unknown extensions don't produce false positives.
 *
 * Key insight: a .pdf file whose bytes say PE is the high-value signal.
 * This map defines what each extension SHOULD look like on the wire.
 */
const EXTENSION_EXPECTED_FORMATS: Record<string, DetectedFormat[]> = {
  pdf: ['pdf'],
  exe: ['pe-executable'],
  scr: ['pe-executable'],
  dll: ['pe-executable'],
  com: ['pe-executable'],
  zip: ['zip'],
  docx: ['zip'],
  xlsx: ['zip'],
  pptx: ['zip'],
  docm: ['zip'],
  xlsm: ['zip'],
  pptm: ['zip'],
  apk: ['zip'],
  jar: ['zip'],
  doc: ['ole-compound'],
  xls: ['ole-compound'],
  ppt: ['ole-compound'],
  msi: ['ole-compound'],
  msg: ['ole-compound'],
  '7z': ['7z'],
  rar: ['rar'],
  gz: ['gzip'],
  tgz: ['gzip'],
  lnk: ['lnk'],
};

function extensionConsistentWithMagic(
  extension: string | null,
  magic: DetectedFormat | null,
): boolean {
  if (!extension) return true;
  if (!magic || magic === 'unknown') return true;
  const expected = EXTENSION_EXPECTED_FORMATS[extension];
  if (!expected) return true;
  return expected.includes(magic);
}

// ---------------------------------------------------------------------------
// Macro detection
// ---------------------------------------------------------------------------

function isMacroBearing(extension: string | null, magic: DetectedFormat | null): boolean {
  if (!extension) return false;
  if (MACRO_EXTENSIONS.has(extension)) return true;
  // Legacy OLE Office files can embed VBA regardless of filename extension;
  // we flag any legacy Office filename whose magic is OLE compound.
  if (LEGACY_OFFICE_EXTENSIONS.has(extension) && magic === 'ole-compound') return true;
  return false;
}

// ---------------------------------------------------------------------------
// Encrypted-archive detection
// ---------------------------------------------------------------------------

function isEncryptedZip(buf: Buffer): boolean {
  // ZIP local file header: "PK\x03\x04" then 2 bytes version + 2 bytes flags.
  // Bit 0 of the flags byte = encrypted.
  if (buf.length < 8) return false;
  if (buf[0] !== 0x50 || buf[1] !== 0x4b || buf[2] !== 0x03 || buf[3] !== 0x04) return false;
  const flag = buf[6];
  return flag !== undefined && (flag & 0x01) === 1;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function extensionOf(filename: string | null): string | null {
  if (!filename) return null;
  const dot = filename.lastIndexOf('.');
  if (dot === -1 || dot === filename.length - 1) return null;
  return filename.slice(dot + 1).toLowerCase();
}

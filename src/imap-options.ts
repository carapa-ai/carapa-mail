// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

/**
 * ImapFlow options for upstream servers whose COMPRESS=DEFLATE stream breaks.
 * Yahoo corrupts the compressed stream (zlib "invalid distance too far back"), which
 * drops the connection about every five minutes; every other host keeps compression.
 */
export function imapCompressionOptions(host: string): { disableCompression?: true } {
  return /(^|\.)yahoo\./i.test(host) ? { disableCompression: true } : {};
}

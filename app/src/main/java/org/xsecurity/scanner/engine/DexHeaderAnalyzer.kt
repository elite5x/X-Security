package org.xsecurity.scanner.engine

import java.io.File
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets

/**
 * Bounded inspection of DEX headers embedded in raw APK bytes. This is useful when a ZIP
 * central directory is unreadable: it reports format metadata without treating a DEX header
 * as a malware verdict or trusting it as an extracted ZIP entry.
 */
internal object DexHeaderAnalyzer {
    private const val HEADER_SIZE = 112
    private const val BUFFER_SIZE = 64 * 1024
    private const val MAX_HEADERS = 64
    private const val LITTLE_ENDIAN_TAG = 0x12345678L
    private const val REVERSE_ENDIAN_TAG = 0x78563412L
    private const val MAX_RAW_SCAN_BYTES = 512L * 1024L * 1024L
    private val MAGIC_PREFIX = byteArrayOf('d'.code.toByte(), 'e'.code.toByte(), 'x'.code.toByte(), '\n'.code.toByte())

    enum class Endian { LITTLE, BIG, UNKNOWN }

    data class Header(
        val offset: Long,
        val version: String,
        val complete: Boolean,
        val fileSize: Long? = null,
        val headerSize: Long? = null,
        val endian: Endian = Endian.UNKNOWN,
        val stringIdsSize: Long? = null,
        val methodIdsSize: Long? = null,
        val classDefsSize: Long? = null,
        val structurallyValid: Boolean = false
    ) {
        fun summary(): String = when {
            !complete -> "Raw DEX magic at offset $offset has a truncated header (version $version)."
            structurallyValid ->
                "Raw DEX header at offset $offset: version $version, declared size $fileSize bytes, " +
                    "$stringIdsSize strings, $methodIdsSize methods, $classDefsSize classes; header fields are consistent."
            else ->
                "Raw DEX header at offset $offset: version $version, declared size $fileSize bytes, " +
                    "header fields are inconsistent."
        }
    }

    data class Analysis(val headers: List<Header>, val scannedBytes: Long, val truncated: Boolean)

    fun analyze(file: File, maxBytes: Long = MAX_RAW_SCAN_BYTES): Analysis {
        if (!file.isFile || file.length() <= 0L || maxBytes <= 0L) {
            return Analysis(emptyList(), 0L, truncated = false)
        }

        val scanLimit = minOf(file.length(), maxBytes)
        val headers = ArrayList<Header>()
        val window = ByteArray(BUFFER_SIZE + MAGIC_PREFIX.size - 1)
        var carry = 0
        var scanned = 0L
        var lastHeaderOffset = -1L
        var reachedHeaderLimit = false

        RandomAccessFile(file, "r").use { input ->
            while (scanned < scanLimit) {
                val requested = minOf(BUFFER_SIZE.toLong(), scanLimit - scanned).toInt()
                val count = input.read(window, carry, requested)
                if (count <= 0) break

                val baseOffset = scanned - carry
                val windowSize = carry + count
                var index = 0
                val lastPossibleStart = windowSize - 8
                while (index <= lastPossibleStart) {
                    if (isDexMagic(window, index)) {
                        val offset = baseOffset + index
                        if (offset > lastHeaderOffset) {
                            headers += readHeader(input, offset, file.length())
                            lastHeaderOffset = offset
                            if (headers.size >= MAX_HEADERS) {
                                reachedHeaderLimit = true
                                break
                            }
                        }
                        index += 8
                    } else {
                        index++
                    }
                }

                scanned += count
                if (reachedHeaderLimit) break
                carry = minOf(MAGIC_PREFIX.size + 3, windowSize)
                if (carry > 0) {
                    System.arraycopy(window, windowSize - carry, window, 0, carry)
                }
            }
        }

        return Analysis(
            headers = headers,
            scannedBytes = scanned.coerceAtMost(scanLimit),
            truncated = file.length() > scanLimit || reachedHeaderLimit
        )
    }

    private fun isDexMagic(bytes: ByteArray, offset: Int): Boolean =
        offset >= 0 && offset + 8 <= bytes.size &&
            bytes[offset] == MAGIC_PREFIX[0] &&
            bytes[offset + 1] == MAGIC_PREFIX[1] &&
            bytes[offset + 2] == MAGIC_PREFIX[2] &&
            bytes[offset + 3] == MAGIC_PREFIX[3] &&
            isAsciiDigit(bytes[offset + 4]) &&
            isAsciiDigit(bytes[offset + 5]) &&
            isAsciiDigit(bytes[offset + 6]) &&
            bytes[offset + 7] == 0.toByte()

    private fun isAsciiDigit(value: Byte): Boolean = (value.toInt() and 0xff) in 0x30..0x39

    private fun readHeader(input: RandomAccessFile, offset: Long, fileLength: Long): Header {
        val savedPosition = input.filePointer
        try {
            input.seek(offset)
            val available = (fileLength - offset).coerceAtLeast(0L)
            val headerBytes = ByteArray(minOf(HEADER_SIZE.toLong(), available).toInt())
            var copied = 0
            while (copied < headerBytes.size) {
                val count = input.read(headerBytes, copied, headerBytes.size - copied)
                if (count < 0) break
                copied += count
            }
            val version = String(headerBytes, 4, minOf(3, (headerBytes.size - 4).coerceAtLeast(0)), StandardCharsets.US_ASCII)
            if (copied < HEADER_SIZE) {
                return Header(offset = offset, version = version, complete = false)
            }

            val littleEndianTag = uint32(headerBytes, 40, Endian.LITTLE)
            val endian = when (littleEndianTag) {
                LITTLE_ENDIAN_TAG -> Endian.LITTLE
                REVERSE_ENDIAN_TAG -> Endian.BIG
                else -> Endian.UNKNOWN
            }
            val fileSize = uint32(headerBytes, 32, endian.takeIf { it != Endian.UNKNOWN } ?: Endian.LITTLE)
            val headerSize = uint32(headerBytes, 36, endian.takeIf { it != Endian.UNKNOWN } ?: Endian.LITTLE)
            val stringIdsSize = uint32(headerBytes, 56, endian.takeIf { it != Endian.UNKNOWN } ?: Endian.LITTLE)
            val methodIdsSize = uint32(headerBytes, 88, endian.takeIf { it != Endian.UNKNOWN } ?: Endian.LITTLE)
            val classDefsSize = uint32(headerBytes, 96, endian.takeIf { it != Endian.UNKNOWN } ?: Endian.LITTLE)
            val valid = endian != Endian.UNKNOWN &&
                headerSize == HEADER_SIZE.toLong() &&
                fileSize >= HEADER_SIZE &&
                fileSize <= available

            return Header(
                offset = offset,
                version = version,
                complete = true,
                fileSize = fileSize,
                headerSize = headerSize,
                endian = endian,
                stringIdsSize = stringIdsSize,
                methodIdsSize = methodIdsSize,
                classDefsSize = classDefsSize,
                structurallyValid = valid
            )
        } finally {
            input.seek(savedPosition)
        }
    }

    private fun uint32(bytes: ByteArray, offset: Int, endian: Endian): Long {
        val a = bytes[offset].toLong() and 0xff
        val b = bytes[offset + 1].toLong() and 0xff
        val c = bytes[offset + 2].toLong() and 0xff
        val d = bytes[offset + 3].toLong() and 0xff
        return when (endian) {
            Endian.LITTLE -> a or (b shl 8) or (c shl 16) or (d shl 24)
            Endian.BIG -> (a shl 24) or (b shl 16) or (c shl 8) or d
            Endian.UNKNOWN -> 0L
        }
    }
}

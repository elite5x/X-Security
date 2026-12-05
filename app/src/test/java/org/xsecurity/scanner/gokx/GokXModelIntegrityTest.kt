package org.xsecurity.scanner.gokx

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.xsecurity.scanner.BuildConfig
import java.io.File
import java.io.RandomAccessFile

class GokXModelIntegrityTest {
    @Test
    fun debugModelHashBypassIsExplicitlyEnabledForTheDebugVariant() {
        assertTrue(BuildConfig.BUILD_DEBUG)
    }

    @Test
    fun debugMayBypassOnlyThePinnedHashWhileReleasePolicyRejectsMismatch() {
        val model = File.createTempFile("gokx-model-test-", ".onnx")
        model.deleteOnExit()
        model.writeBytes(ByteArray(14_319) { index -> index.toByte() })

        assertTrue(GokXOnnxEngine.modelPassesIntegrityPolicy(model, allowHashMismatch = true))
        assertFalse(GokXOnnxEngine.modelPassesIntegrityPolicy(model, allowHashMismatch = false))
    }

    @Test
    fun debugBypassStillEnforcesPinnedModelSizeAndMaximumBound() {
        val empty = File.createTempFile("gokx-model-empty-", ".onnx")
        empty.deleteOnExit()
        assertFalse(GokXOnnxEngine.modelPassesIntegrityPolicy(empty, allowHashMismatch = true))

        val wrongSize = File.createTempFile("gokx-model-size-", ".onnx")
        wrongSize.deleteOnExit()
        wrongSize.writeBytes(ByteArray(14_318))
        assertFalse(GokXOnnxEngine.modelPassesIntegrityPolicy(wrongSize, allowHashMismatch = true))

        val oversized = File.createTempFile("gokx-model-large-", ".onnx")
        oversized.deleteOnExit()
        RandomAccessFile(oversized, "rw").use { file ->
            file.setLength(GokXOnnxEngine.MAX_MODEL_BYTES + 1L)
        }
        assertFalse(GokXOnnxEngine.modelPassesIntegrityPolicy(oversized, allowHashMismatch = true))
    }
}

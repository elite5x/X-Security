package org.xsecurity.scanner.gokx

import android.content.Context
import ai.onnxruntime.OnnxTensor
import ai.onnxruntime.OrtEnvironment
import ai.onnxruntime.OrtSession
import org.xsecurity.scanner.engine.GokXAssessment
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.FloatBuffer
import java.security.MessageDigest

/** CPU-only ONNX Runtime wrapper for the bundled, hash-pinned GökX INT8 model. */
internal class GokXOnnxEngine private constructor(
    private val environment: OrtEnvironment,
    private val session: OrtSession
) : AutoCloseable {
    private val inferenceLock = Any()
    @Volatile
    private var closed = false

    /** Returns the raw mean squared reconstruction error, not a probability or verdict. */
    fun reconstructionMse(vector: GokXFeatureVector): Float = synchronized(inferenceLock) {
        check(!closed) { "GökX runtime is closed" }
        val input = vector.toInputArray()
        require(input.size == FEATURE_COUNT) { "Unexpected GökX input size" }
        require(input.all { it.isFinite() && it in 0f..1f }) { "Invalid GökX feature value" }

        val buffer: FloatBuffer = ByteBuffer
            .allocateDirect(input.size * Float.SIZE_BYTES)
            .order(ByteOrder.nativeOrder())
            .asFloatBuffer()
        buffer.put(input)
        buffer.position(0)

        OnnxTensor.createTensor(environment, buffer, longArrayOf(1L, FEATURE_COUNT.toLong())).use { tensor ->
            session.run(mapOf(INPUT_NAME to tensor)).use { output ->
                val rows = output[0].value as? Array<*>
                    ?: throw IllegalStateException("GökX output is not a 2D float tensor")
                val reconstructed = rows.firstOrNull() as? FloatArray
                    ?: throw IllegalStateException("GökX output row is missing")
                if (reconstructed.size != FEATURE_COUNT) {
                    throw IllegalStateException("Unexpected GökX output dimension")
                }
                var sum = 0.0
                for (index in input.indices) {
                    val value = reconstructed[index]
                    if (!value.isFinite()) throw IllegalStateException("GökX produced a non-finite output")
                    val delta = input[index].toDouble() - value.toDouble()
                    sum += delta * delta
                }
                (sum / FEATURE_COUNT.toDouble()).toFloat().also {
                    if (!it.isFinite() || it < 0f) throw IllegalStateException("Invalid GökX reconstruction error")
                }
            }
        }
    }

    override fun close() = synchronized(inferenceLock) {
        if (!closed) {
            closed = true
            session.close()
        }
    }

    companion object {
        const val MODEL_ASSET = "models/gokx_autoencoder_int8.onnx"
        private const val MODEL_FILE = "gokx_autoencoder_int8.onnx"
        private const val EXPECTED_BYTES = 14_319L
        private const val MAX_MODEL_BYTES = 30L * 1024L * 1024L
        private const val FEATURE_COUNT = 96
        private const val INPUT_NAME = "input"
        private const val OUTPUT_NAME = "reconstructed"
        private const val INTRA_OP_THREADS = 2

        fun create(context: Context): GokXOnnxEngine {
            val appContext = context.applicationContext
            val modelFile = resolveBundledModel(appContext)
            val environment = OrtEnvironment.getEnvironment()
            // GökX is strictly local. Suppress non-essential runtime telemetry before
            // creating an inference session; the manifest also removes the AAR initializer.
            environment.setTelemetry(false)
            val options = OrtSession.SessionOptions()
            try {
                options.setIntraOpNumThreads(INTRA_OP_THREADS)
                options.setInterOpNumThreads(1)
                options.setOptimizationLevel(OrtSession.SessionOptions.OptLevel.ALL_OPT)
                options.setCPUArenaAllocator(true)
                val session = environment.createSession(modelFile.absolutePath, options)
                if (INPUT_NAME !in session.inputNames || OUTPUT_NAME !in session.outputNames) {
                    session.close()
                    throw IllegalStateException("GökX model interface does not match the pinned schema")
                }
                return GokXOnnxEngine(environment, session)
            } finally {
                options.close()
            }
        }

        private fun resolveBundledModel(context: Context): File {
            val directory = File(context.noBackupFilesDir, "gokx-models")
            if (!directory.isDirectory && !directory.mkdirs()) {
                throw IllegalStateException("GökX model storage is unavailable")
            }
            val target = File(directory, MODEL_FILE)
            if (target.isFile && target.length() == EXPECTED_BYTES && sha256(target) == GokXAssessment.MODEL_SHA256) {
                return target
            }

            val temporary = File(directory, "$MODEL_FILE.tmp")
            try {
                context.assets.open(MODEL_ASSET).use { input ->
                    FileOutputStream(temporary).use { output ->
                        val buffer = ByteArray(8 * 1024)
                        var copied = 0L
                        while (true) {
                            val count = input.read(buffer)
                            if (count < 0) break
                            if (count == 0) continue
                            copied += count
                            if (copied > MAX_MODEL_BYTES || copied > EXPECTED_BYTES) {
                                throw IllegalStateException("GökX asset exceeds its pinned size")
                            }
                            output.write(buffer, 0, count)
                        }
                        output.fd.sync()
                    }
                }
                if (temporary.length() != EXPECTED_BYTES || sha256(temporary) != GokXAssessment.MODEL_SHA256) {
                    throw IllegalStateException("GökX model integrity check failed")
                }
                if (target.exists() && !target.delete()) {
                    throw IllegalStateException("An old GökX model could not be replaced")
                }
                if (!temporary.renameTo(target)) {
                    temporary.copyTo(target, overwrite = true)
                    temporary.delete()
                }
                if (target.length() != EXPECTED_BYTES || sha256(target) != GokXAssessment.MODEL_SHA256) {
                    target.delete()
                    throw IllegalStateException("GökX model integrity check failed after copy")
                }
                return target
            } finally {
                if (temporary.exists()) temporary.delete()
            }
        }

        private fun sha256(file: File): String {
            val digest = MessageDigest.getInstance("SHA-256")
            FileInputStream(file).use { input ->
                val buffer = ByteArray(8 * 1024)
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    if (count > 0) digest.update(buffer, 0, count)
                }
            }
            return digest.digest().joinToString("") { byte -> "%02x".format(byte.toInt() and 0xff) }
        }
    }
}

/** Lazy process-wide session. The app context is not retained by the runtime. */
internal object GokXOnnxRuntime {
    @Volatile
    private var instance: GokXOnnxEngine? = null

    @Volatile
    private var initializationFailure: Throwable? = null

    fun get(context: Context): GokXOnnxEngine {
        instance?.let { return it }
        initializationFailure?.let { throw IllegalStateException("GökX runtime is unavailable", it) }
        return synchronized(this) {
            instance ?: run {
                initializationFailure?.let { throw IllegalStateException("GökX runtime is unavailable", it) }
                try {
                    GokXOnnxEngine.create(context.applicationContext).also { instance = it }
                } catch (error: Exception) {
                    initializationFailure = error
                    throw error
                } catch (error: LinkageError) {
                    // A missing/incompatible native AAR must disable only this optional model,
                    // not abort the surrounding YARA/ClamAV scan. Cache it to avoid retrying
                    // once per APK during a device scan.
                    initializationFailure = error
                    throw error
                }
            }
        }
    }

    /** Close native resources when the user turns the optional diagnostic off. */
    fun release() = synchronized(this) {
        val previous = instance
        instance = null
        initializationFailure = null
        runCatching { previous?.close() }
        Unit
    }
}

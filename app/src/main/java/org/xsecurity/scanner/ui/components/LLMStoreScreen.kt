package org.xsecurity.scanner.ui.components

import android.content.Context
import android.os.Environment
import android.util.Log
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CloudDownload
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.Info
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.io.File
import java.io.FileOutputStream

/**
 * LLMStore: Yerel dil modellerinin yönetildiği depo.
 * Llama.cpp uyumlu GGUF modellerini destekler.
 */
object LLMStore {
    private const val MODELS_DIR = "llm_store/models"
    
    fun getModelsDirectory(context: Context): File {
        val dir = File(context.filesDir, MODELS_DIR)
        if (!dir.exists()) dir.mkdirs()
        return dir
    }

    fun listModels(context: Context): List<File> {
        return getModelsDirectory(context).listFiles()?.toList() ?: emptyList()
    }

    suspend fun downloadModel(context: Context, url: String, fileName: String, onProgress: (Float) -> Unit): Result<File> {
        return try {
            val destination = File(getModelsDirectory(context), fileName)
            val connection = java.net.URL(url).openConnection() as java.net.HttpURLConnection
            connection.connect()
            
            val fileSize = connection.contentLength
            connection.inputStream.use { input ->
                FileOutputStream(destination).use { output ->
                    val buffer = ByteArray(8192)
                    var bytesRead: Int
                    var totalBytesRead = 0L
                    while (input.read(buffer).also { bytesRead = it } != -1) {
                        output.write(buffer, 0, bytesRead)
                        totalBytesRead += bytesRead
                        if (fileSize > 0) onProgress(totalBytesRead.toFloat() / fileSize)
                    }
                }
            }
            Result.success(destination)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    fun deleteModel(context: Context, modelFile: File): Boolean {
        return modelFile.delete()
    }
}

@Composable
fun LLMStoreScreen(
    context: android.content.Context,
    onBack: () -> Unit
) {
    var models by remember { mutableStateOf(LLMStore.listModels(context)) }
    var downloadingModel by remember { mutableStateOf<Pair<String, Float>?>(null) }

    // Tavsiye edilen model
    val suggestedModel = "Qwen-3.5-0.6B-Q4_K_M"
    val suggestedUrl = "https://huggingface.co/etc/qwen-gguf/resolve/main/qwen-0.6b-q4.gguf"

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp)
    ) {
        Text(
            text = "LLM Store",
            style = MaterialTheme.typography.headlineMedium,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(bottom = 16.dp)
        )

        // Önerilen Model Kartı
        Card(
            modifier = Modifier.fillMaxWidth().padding(bottom = 24.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer)
        ) {
            Column(modifier = Modifier.padding(16.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Default.Info, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("Önerilen Model", fontWeight = FontWeight.Bold)
                }
                Text("$suggestedModel (~760MB RAM)")
                Spacer(Modifier.height(8.dp))
                Button(
                    onClick = {
                        // Basitleştirilmiş indirme başlatma logic'i
                        // Gerçek uygulamada ViewModel üzerinden yönetilmeli
                    },
                    modifier = Modifier.align(Alignment.End)
                ) {
                    Text("HuggingFace'den İndir")
                }
            }
        }

        Text("Yüklü Modeller", style = MaterialTheme.typography.titleMedium)
        Spacer(Modifier.height(8.dp))

        if (models.isEmpty()) {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text("Henüz yüklü model yok.", color = Color.Gray)
            }
        } else {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(models) { file ->
                    ModelItem(file = file, onDelete = {
                        LLMStore.deleteModel(context, file)
                        models = LLMStore.listModels(context)
                    })
                }
            }
        }
    }
}

@Composable
private fun ModelItem(file: File, onDelete: () -> Unit) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(Icons.Default.Folder, contentDescription = null)
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(file.name, fontWeight = FontWeight.Medium)
                Text("${(file.length() / 1024 / 1024)} MB", fontSize = 12.sp, color = Color.Gray)
            }
            IconButton(onClick = onDelete) {
                Icon(Icons.Default.Delete, contentDescription = "Sil", tint = Color.Red)
            }
        }
    }
}

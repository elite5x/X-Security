package org.xsecurity.scanner.ui.components

import androidx.compose.animation.*
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material.icons.filled.Send
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.xsecurity.scanner.ai.AIMessage
import org.xsecurity.scanner.ai.AICoreFramework

@Composable
fun AIChatScreen(
    onBack: () -> Unit
) {
    var inputText by remember { mutableStateOf("") }
    val chatMessages = remember { mutableStateListOf<AIMessage>() }
    val listState = rememberLazyListState()
    
    // MateriaYou3 Stil Paleti
    val aiPrimaryColor = Color(0xFF8B5CF6) // Violet
    val userBubbleColor = Color(0xFF2D2F36)
    val aiBubbleColor = Color(0xFF1E1F24)

    // Başlangıç mesajı
    LaunchedEffect(Unit) {
        chatMessages.add(AIMessage("Merhaba! Ben X-Security AI. Sana nasıl yardımcı olabilirim?", isUser = false))
    }

    Box(modifier = Modifier.fillMaxSize().background(Color(0xFF0F1115))) {
        Column(modifier = Modifier.fillMaxSize()) {
            // TOP BAR
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(16.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                IconButton(onClick = onBack) {
                    Icon(Icons.Default.ArrowBack, contentDescription = "Back", tint = Color.White)
                }
                Text(
                    text = "X-Security Intelligence",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    color = Color.White
                )
            }

            // CHAT AREA
            LazyColumn(
                state = listState,
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
                contentPadding = PaddingValues(bottom = 100.dp)
            ) {
                items(chatMessages) { msg ->
                    ChatBubble(msg, aiPrimaryColor, userBubbleColor, aiBubbleColor)
                }
            }

            // SUGGESTION BALLOONS (Max 3)
            SuggestionArea(
                suggestions = listOf("EDR Durumu Nedir?", "Son Logları Oku", "Sistem Sağlığı"),
                onSuggestionClick = { suggestion ->
                    inputText = suggestion
                }
            )

            // INPUT FIELD
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(16.dp)
                    .padding(bottom = 32.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                TextField(
                    value = inputText,
                    onValueChange = { inputText = it },
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(24.dp)),
                    placeholder = { Text("Sorunuzu yazın...", color = Color.Gray) },
                    colors = TextFieldDefaults.colors(
                        focusedContainerColor = Color(0xFF1A1D24),
                        unfocusedContainerColor = Color(0xFF1A1D24),
                        focusedIndicatorColor = Color.Transparent,
                        unfocusedIndicatorColor = Color.Transparent,
                        focusedTextColor = Color.White,
                        unfocusedTextColor = Color.White
                    ),
                    singleLine = true
                )
                Spacer(Modifier.width(8.dp))
                FloatingActionButton(
                    onClick = {
                        if (inputText.isNotBlank()) {
                            val userMsg = inputText
                            chatMessages.add(AIMessage(userMsg, isUser = true))
                            inputText = ""
                            
                            // Simulate AI Thinking & Tool Calling
                            chatMessages.add(AIMessage("Düşünüyorum...", isUser = false))
                            
                            // Burada normalde LLM devreye girer, biz Framework'ü simüle ediyoruz
                            val response = when {
                                userMsg.contains("EDR", ignoreCase = true) -> AICoreFramework.executeTool(AICoreFramework.Tool.READ_EDR_STATUS)
                                userMsg.contains("Log", ignoreCase = true) -> AICoreFramework.executeTool(AICoreFramework.Tool.READ_LOGCAT)
                                userMsg.contains("Sağlık", ignoreCase = true) -> AICoreFramework.executeTool(AICoreFramework.Tool.SYSTEM_HEALTH_CHECK)
                                else -> AICoreFramework.ToolResponse.Success("Sana nasıl yardımcı olabilirim?")
                            }
                            
                            // Son cevabı güncelle
                            chatMessages[chatMessages.size - 1] = when(response) {
                                is AICoreFramework.ToolResponse.Success -> AIMessage(response.data, isUser = false)
                                is AICoreFramework.ToolResponse.Error -> AIMessage("Hata: ${response.message}", isUser = false)
                            }
                        }
                    },
                    containerColor = aiPrimaryColor,
                    contentColor = Color.White,
                    modifier = Modifier.size(56.dp)
                ) {
                    Icon(Icons.Default.Send, contentDescription = "Send")
                }
            }
        }
    }
}

@Composable
fun ChatBubble(msg: AIMessage, aiColor: Color, userColor: Color, aiBgColor: Color) {
    val alignment = if (msg.isUser) Alignment.CenterEnd else Alignment.CenterStart
    val bubbleColor = if (msg.isUser) userColor else aiBgColor
    val textColor = Color.White

    Box(modifier = Modifier.fillMaxWidth(), contentAlignment = alignment) {
        Surface(
            color = bubbleColor,
            shape = RoundedCornerShape(
                topStart = 16.dp,
                topEnd = 16.dp,
                bottomStart = if (msg.isUser) 16.dp else 0.dp,
                bottomEnd = if (msg.isUser) 0.dp else 16.dp
            ),
            modifier = Modifier.widthIn(max = 300.dp).padding(horizontal = 8.dp)
        ) {
            Text(
                text = msg.text,
                modifier = Modifier.padding(12.dp),
                color = textColor,
                fontSize = 15.sp
            )
        }
    }
}

@Composable
fun SuggestionArea(suggestions: List<String>, onSuggestionClick: (String) -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.End,
        verticalAlignment = Alignment.CenterVertically
    ) {
        suggestions.take(3).forEach { suggestion ->
            Box(
                modifier = Modifier
                    .padding(start = 8.dp)
                    .clip(RoundedCornerShape(16.dp))
                    .background(Color(0xFF1A1D24))
                    .clickable { onSuggestionClick(suggestion) }
                    .padding(horizontal = 12.dp, vertical = 6.dp)
            ) {
                Text(
                    text = suggestion,
                    color = Color(0xFFBB86FC),
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium
                )
            }
        }
    }
}

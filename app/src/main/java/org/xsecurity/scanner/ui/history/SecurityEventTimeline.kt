package org.xsecurity.scanner.ui.history

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.xsecurity.scanner.R
import org.xsecurity.scanner.securitylog.SecurityEventLog
import org.xsecurity.scanner.securitylog.SecurityEventLogEntry
import org.xsecurity.scanner.securitylog.SecuritySensor
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Persistent, privacy-minimized timeline of sensor events visible to X-Security. */
@Composable
fun SecurityEventTimeline(
    events: List<SecurityEventLogEntry>,
    modifier: Modifier = Modifier
) {
    var alertsOnly by remember { mutableStateOf(false) }
    val visibleEvents = remember(events, alertsOnly) {
        if (alertsOnly) events.filter { it.suspicious } else events
    }
    val formatter = remember { SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault()) }

    Column(
        modifier = modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Text(
            text = stringResource(R.string.security_event_scope_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            text = stringResource(R.string.security_event_retention, SecurityEventLog.RETENTION_DAYS),
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            FilterChip(
                selected = !alertsOnly,
                onClick = { alertsOnly = false },
                label = { Text(stringResource(R.string.security_event_filter_all, events.size)) }
            )
            FilterChip(
                selected = alertsOnly,
                onClick = { alertsOnly = true },
                label = {
                    Text(
                        stringResource(
                            R.string.security_event_filter_alerts,
                            events.count { it.suspicious }
                        )
                    )
                }
            )
        }

        if (visibleEvents.isEmpty()) {
            Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text(
                    text = stringResource(
                        if (alertsOnly && events.isNotEmpty()) {
                            R.string.security_event_no_alerts
                        } else {
                            R.string.security_event_empty
                        }
                    ),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(20.dp)
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(bottom = 16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(visibleEvents) { event ->
                    SecurityEventCard(event = event, formatter = formatter)
                }
            }
        }
    }
}

@Composable
private fun SecurityEventCard(
    event: SecurityEventLogEntry,
    formatter: SimpleDateFormat
) {
    val severityColor = if (event.suspicious) {
        MaterialTheme.colorScheme.error
    } else {
        MaterialTheme.colorScheme.primary
    }
    val sensorLabel = stringResource(
        if (event.sensor == SecuritySensor.CAMERA) R.string.security_event_camera
        else R.string.security_event_microphone
    )
    val processState = stringResource(
        when (event.appForeground) {
            true -> R.string.security_event_foreground
            false -> R.string.security_event_background
            null -> R.string.security_event_process_unknown
        }
    )
    val displayState = stringResource(
        if (event.screenInteractive) R.string.security_event_screen_on
        else R.string.security_event_screen_off
    )
    val time = remember(event.timestampMillis, formatter) {
        formatter.format(Date(event.timestampMillis))
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(10.dp)
                        .background(severityColor, CircleShape)
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = stringResource(R.string.security_event_access_title, sensorLabel),
                    modifier = Modifier.weight(1f),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold
                )
                Text(
                    text = stringResource(
                        if (event.suspicious) R.string.security_event_suspicious
                        else R.string.security_event_observed
                    ),
                    style = MaterialTheme.typography.labelSmall,
                    color = severityColor
                )
            }
            Text(
                text = event.packageName,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Medium
            )
            Text(
                text = stringResource(R.string.security_event_details, time, processState, displayState),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

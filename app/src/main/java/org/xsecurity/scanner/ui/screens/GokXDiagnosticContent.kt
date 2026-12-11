package org.xsecurity.scanner.ui.screens

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import org.xsecurity.scanner.R
import org.xsecurity.scanner.engine.GokXAssessment
import java.util.Locale

@Composable
internal fun GokXDiagnosticContent(assessment: GokXAssessment) {
    when (assessment.status) {
        GokXAssessment.Status.UNCALIBRATED -> {
            val mse = assessment.rawMse
            if (mse != null) {
                Text(
                    text = stringResource(R.string.gokx_mse, String.format(Locale.US, "%.6f", mse)),
                    style = MaterialTheme.typography.bodyMedium
                )
            }
            Text(
                text = stringResource(
                    R.string.gokx_coverage,
                    assessment.observedFeatureCount,
                    assessment.totalFeatureCount
                ),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            if (assessment.evaluatedApkCount > 1 || assessment.skippedApkCount > 0) {
                Text(
                    text = stringResource(
                        R.string.gokx_apk_counts,
                        assessment.evaluatedApkCount,
                        assessment.skippedApkCount
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Text(
                text = stringResource(R.string.gokx_not_a_verdict),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        GokXAssessment.Status.UNAVAILABLE -> {
            Text(
                text = stringResource(R.string.gokx_unavailable),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            assessment.diagnosticCode?.let { code ->
                Text(
                    text = stringResource(code.messageResource()),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
        }
        GokXAssessment.Status.UNSUPPORTED_INPUT -> Text(
            text = stringResource(R.string.gokx_unsupported),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        GokXAssessment.Status.INCOMPLETE_SCAN -> Text(
            text = stringResource(R.string.gokx_incomplete),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

private fun GokXAssessment.DiagnosticCode.messageResource(): Int = when (this) {
    GokXAssessment.DiagnosticCode.NATIVE_RUNTIME_UNAVAILABLE -> R.string.gokx_native_runtime_unavailable
    GokXAssessment.DiagnosticCode.MODEL_OR_SESSION_UNAVAILABLE -> R.string.gokx_model_unavailable
    GokXAssessment.DiagnosticCode.INFERENCE_FAILED -> R.string.gokx_inference_failed
}

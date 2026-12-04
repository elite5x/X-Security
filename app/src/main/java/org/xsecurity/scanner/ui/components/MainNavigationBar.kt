package org.xsecurity.scanner.ui.components

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import org.xsecurity.scanner.R

/** Top-level destinations. The update center is a page, not a floating action. */
enum class MainDestination { HOME, UPDATES }

@Composable
fun MainNavigationBar(
    selected: MainDestination,
    onSelect: (MainDestination) -> Unit
) {
    NavigationBar {
        NavigationBarItem(
            selected = selected == MainDestination.HOME,
            onClick = { onSelect(MainDestination.HOME) },
            icon = { Icon(Icons.Filled.Home, contentDescription = null) },
            label = { Text(stringResource(R.string.main_nav_home)) }
        )
        NavigationBarItem(
            selected = selected == MainDestination.UPDATES,
            onClick = { onSelect(MainDestination.UPDATES) },
            icon = { Icon(Icons.Filled.Refresh, contentDescription = null) },
            label = { Text(stringResource(R.string.main_nav_updates)) }
        )
    }
}

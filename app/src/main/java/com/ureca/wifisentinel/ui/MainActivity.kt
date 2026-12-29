package com.ureca.wifisentinel.ui

import android.Manifest
import android.content.pm.PackageManager
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.ureca.wifisentinel.collect.ProbeEngine
import com.ureca.wifisentinel.collect.WifiScanner
import com.ureca.wifisentinel.data.DatasetWriter
import com.ureca.wifisentinel.detect.*
import com.ureca.wifisentinel.model.*
import kotlinx.coroutines.launch

/**
 * Single-screen collector: label the network you're on, Run probe, read the
 * on-device verdict + evidence, Save. Detection-only — nothing is transmitted.
 */
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { MaterialTheme(colorScheme = darkColorScheme()) { CollectScreen() } }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CollectScreen() {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    val scope = rememberCoroutineScope()
    val writer = remember { DatasetWriter(ctx) }
    val scanner = remember { WifiScanner(ctx) }
    val engine = remember { ProbeEngine(ctx) }

    var hasLoc by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(ctx, Manifest.permission.ACCESS_FINE_LOCATION)
                == PackageManager.PERMISSION_GRANTED
        )
    }
    val permLauncher = androidx.activity.compose.rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { hasLoc = it }

    var label by remember { mutableStateOf(Label.UNKNOWN) }
    var venue by remember { mutableStateOf(Venue.CAFE) }
    var ssid by remember { mutableStateOf("") }
    var bssid by remember { mutableStateOf("") }
    var security by remember { mutableStateOf(Security.OPEN) }
    var probe by remember { mutableStateOf<ProbeFeatures?>(null) }
    var busy by remember { mutableStateOf(false) }
    var log by remember { mutableStateOf(listOf<String>()) }
    var saved by remember { mutableIntStateOf(writer.count()) }
    var saveMsg by remember { mutableStateOf("") }

    val sample: Sample? = probe?.let {
        Sample(
            timestamp = System.currentTimeMillis() / 1000,
            collector = "android",
            label = label, venue = venue,
            scan = ScanFeatures(ssid, bssid.trim().lowercase(), 0, 0, security),
            probe = it,
        )
    }
    val assessment = sample?.let { assess(it) }

    Column(
        Modifier.fillMaxSize().padding(16.dp).verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Text("Wi-Fi Sentinel", fontSize = 22.sp, fontWeight = FontWeight.Bold)
        Text("UReCA client-side rogue-AP collector · $saved saved · detection-only",
            fontSize = 12.sp, color = Color.Gray)

        if (!hasLoc) {
            Button(onClick = { permLauncher.launch(Manifest.permission.ACCESS_FINE_LOCATION) }) {
                Text("Grant location (needed to read SSID/BSSID)")
            }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            EnumDropdown("Label", label, Label.entries) { label = it }
            EnumDropdown("Venue", venue, Venue.entries) { venue = it }
        }
        OutlinedTextField(ssid, { ssid = it }, label = { Text("SSID") }, singleLine = true,
            modifier = Modifier.fillMaxWidth())
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(bssid, { bssid = it }, label = { Text("BSSID") }, singleLine = true,
                modifier = Modifier.weight(1f))
            EnumDropdown("Security", security, Security.entries) { security = it }
        }

        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Button(enabled = !busy, onClick = {
                busy = true; saveMsg = ""
                scope.launch {
                    if (hasLoc) {
                        val sc = scanner.currentNetwork()
                        if (ssid.isEmpty()) ssid = sc.ssid
                        if (bssid.isEmpty()) bssid = sc.bssid
                        security = sc.security
                    }
                    val (p, lg) = engine.collect()
                    probe = p; log = lg; busy = false
                }
            }) { Text("▶ Run probe") }
            if (busy) CircularProgressIndicator(Modifier.size(22.dp))
        }

        HorizontalDivider()

        if (assessment != null) {
            val (txt, col) = when (assessment.verdict) {
                Verdict.LEGIT -> "LEGIT" to Color(0xFF3CBE5A)
                Verdict.SUSPICIOUS -> "SUSPICIOUS" to Color(0xFFDCAA32)
                Verdict.ROGUE -> "ROGUE" to Color(0xFFDC5050)
            }
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(txt, color = col, fontWeight = FontWeight.Bold, fontSize = 18.sp)
                Text("${(assessment.score * 100).toInt()}% rogue-likelihood", fontSize = 13.sp)
            }
            assessment.evidence.forEach { e ->
                val ec = when (e.severity) {
                    Severity.CRITICAL -> Color(0xFFDC5050)
                    Severity.HIGH -> Color(0xFFDC8C32)
                    Severity.MEDIUM -> Color(0xFFC8BE3C)
                    Severity.LOW -> Color(0xFF96AABE)
                }
                Column(Modifier.padding(top = 4.dp)) {
                    Text("● ${e.code} ${if (e.provable) "[sound]" else "[+%.2f]".format(e.weight)}",
                        color = ec, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                    Text(e.why, fontSize = 12.sp)
                }
            }
            HorizontalDivider()
            val canSave = ssid.isNotBlank() && label != Label.UNKNOWN
            Button(enabled = canSave, onClick = {
                sample?.let { saved = writer.append(it, assessment); saveMsg = "saved · $saved total" }
            }) { Text("💾 Save sample") }
            if (!canSave) Text("set an SSID and a non-Unknown label to save", fontSize = 11.sp, color = Color.Gray)
            if (saveMsg.isNotEmpty()) Text(saveMsg, color = Color(0xFF3CBE5A), fontSize = 12.sp)
        } else {
            Text("run a probe to see the assessment", color = Color.Gray)
        }

        if (log.isNotEmpty()) {
            HorizontalDivider()
            Text("probe detail", fontSize = 11.sp, color = Color.Gray)
            log.forEach { Text(it, fontFamily = FontFamily.Monospace, fontSize = 11.sp) }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun <T : Enum<T>> EnumDropdown(title: String, value: T, options: List<T>, onPick: (T) -> Unit) {
    var open by remember { mutableStateOf(false) }
    ExposedDropdownMenuBox(expanded = open, onExpandedChange = { open = it }) {
        OutlinedTextField(
            value = value.name, onValueChange = {}, readOnly = true, label = { Text(title) },
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = open) },
            modifier = Modifier.menuAnchor(MenuAnchorType.PrimaryNotEditable).width(170.dp),
        )
        ExposedDropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            options.forEach { opt ->
                DropdownMenuItem(text = { Text(opt.name) }, onClick = { onPick(opt); open = false })
            }
        }
    }
}

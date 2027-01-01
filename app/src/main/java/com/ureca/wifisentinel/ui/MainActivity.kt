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
import java.util.UUID

/**
 * Single-screen collector: label the network you're on, Run probe, read the
 * on-device verdict + evidence, Save. Detection-only: ordinary client traffic.
 */
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { MaterialTheme(colorScheme = darkColorScheme()) { CollectScreen() } }
    }
}

/** One completed probe run, with the scan data taken at the same moment. */
private class ProbeRun(val timestamp: Long, val scan: ScanFeatures, val probe: ProbeFeatures)

/** One stay on one network. */
private class Session(val network: String, val id: String = UUID.randomUUID().toString().take(8))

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
        ActivityResultContracts.RequestMultiplePermissions()
    ) { hasLoc = it[Manifest.permission.ACCESS_FINE_LOCATION] == true }

    var label by remember { mutableStateOf(Label.UNKNOWN) }
    var venue by remember { mutableStateOf(Venue.CAFE) }
    var ssid by remember { mutableStateOf("") }
    var bssid by remember { mutableStateOf("") }
    var security by remember { mutableStateOf(Security.OPEN) }
    var venueId by remember { mutableStateOf("") }
    var attack by remember { mutableStateOf(AttackSetup.NONE) }
    // What one probe run measured. SSID/BSSID are snapshotted with it, never carried over.
    var run by remember { mutableStateOf<ProbeRun?>(null) }
    var session by remember { mutableStateOf<Session?>(null) }
    var busy by remember { mutableStateOf(false) }
    var log by remember { mutableStateOf(listOf<String>()) }
    var saved by remember { mutableIntStateOf(writer.count()) }
    var saveMsg by remember { mutableStateOf("") }

    val sample: Sample? = run?.let {
        Sample(
            timestamp = it.timestamp,
            collector = "android",
            label = label, venue = venue,
            scan = it.scan.copy(ssid = ssid, bssid = bssid.trim().lowercase(), security = security),
            probe = it.probe,
            venueId = venueId.trim().lowercase(),
            sessionId = session?.id.orEmpty(),
            attackSetup = if (label == Label.ROGUE) attack else AttackSetup.NONE,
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
            Button(onClick = { permLauncher.launch(arrayOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION)) }) {
                Text("Grant precise location (needed to read SSID/BSSID)")
            }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            EnumDropdown("Label", label, Label.entries) { label = it }
            EnumDropdown("Venue", venue, Venue.entries) { venue = it }
        }
        OutlinedTextField(venueId, { venueId = it }, label = { Text("Venue ID (one per place, e.g. starbucks-abington)") },
            singleLine = true, modifier = Modifier.fillMaxWidth())
        if (label == Label.ROGUE) {
            EnumDropdown("Attack setup", attack, AttackSetup.entries, AttackSetup::title) { attack = it }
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
                busy = true; saveMsg = ""; run = null
                scope.launch {
                    try {
                        val net = engine.wifiNetwork()
                        if (net == null) {
                            log = listOf("not connected to Wi-Fi")
                            return@launch
                        }
                        val before = if (hasLoc) scanner.currentNetwork() else null
                        val key = "$net|${before?.ssid.orEmpty()}"
                        if (session?.network != key) {
                            // New network: nothing typed for the last one may carry over.
                            if (session != null) { label = Label.UNKNOWN; attack = AttackSetup.NONE; ssid = ""; bssid = "" }
                            session = Session(key)
                        }
                        if (before != null && before.ssid.isNotEmpty()) {
                            ssid = before.ssid; bssid = before.bssid; security = before.security
                        }
                        val started = System.currentTimeMillis() / 1000
                        val (p, lg) = engine.collect(net)
                        val after = if (hasLoc) scanner.currentNetwork().ssid else null
                        if (engine.wifiNetwork() != net || after != before?.ssid) {
                            log = listOf("the Wi-Fi network changed during the probe, run it again")
                            return@launch
                        }
                        log = lg
                        run = ProbeRun(started, before ?: ScanFeatures(ssid, bssid, 0, 0, security), p)
                    } finally {
                        busy = false
                    }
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
            val canSave = ssid.isNotBlank() && label != Label.UNKNOWN && venueId.isNotBlank() &&
                (label != Label.ROGUE || attack != AttackSetup.NONE)
            Button(enabled = canSave, onClick = {
                sample?.let { saved = writer.append(it, assessment); saveMsg = "saved · $saved total"; run = null }
            }) { Text("💾 Save sample") }
            if (!canSave) Text("to save, set an SSID, a label, a venue ID and, for Rogue, the attack setup", fontSize = 11.sp, color = Color.Gray)
        } else {
            Text("run a probe to see the assessment", color = Color.Gray)
        }

        if (saveMsg.isNotEmpty()) Text(saveMsg, color = Color(0xFF3CBE5A), fontSize = 12.sp)

        if (log.isNotEmpty()) {
            HorizontalDivider()
            Text("probe detail", fontSize = 11.sp, color = Color.Gray)
            log.forEach { Text(it, fontFamily = FontFamily.Monospace, fontSize = 11.sp) }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun <T : Enum<T>> EnumDropdown(
    title: String, value: T, options: List<T>, text: (T) -> String = { it.name }, onPick: (T) -> Unit,
) {
    var open by remember { mutableStateOf(false) }
    ExposedDropdownMenuBox(expanded = open, onExpandedChange = { open = it }) {
        OutlinedTextField(
            value = text(value), onValueChange = {}, readOnly = true, label = { Text(title) },
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = open) },
            modifier = Modifier.menuAnchor(MenuAnchorType.PrimaryNotEditable).width(170.dp),
        )
        ExposedDropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            options.forEach { opt ->
                DropdownMenuItem(text = { Text(text(opt)) }, onClick = { onPick(opt); open = false })
            }
        }
    }
}

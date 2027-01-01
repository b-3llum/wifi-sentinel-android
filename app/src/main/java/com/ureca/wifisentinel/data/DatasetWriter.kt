package com.ureca.wifisentinel.data

import android.content.Context
import com.ureca.wifisentinel.detect.Assessment
import com.ureca.wifisentinel.model.Sample
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File

/**
 * Append-only dataset writer.
 *
 * `samples.jsonl` is the lossless record and still merges with the macOS
 * collectors. The flat CSV has more columns than theirs, so it goes to its own
 * `samples_v2.csv` rather than being appended under an old header.
 *
 * Files land in the app's external files dir, so you can `adb pull` them.
 */
class DatasetWriter(ctx: Context) {

    private val dir = File(ctx.getExternalFilesDir(null), "wifi-sentinel-data").apply { mkdirs() }
    val jsonl = File(dir, "samples.jsonl")
    val csv = File(dir, "samples_v2.csv")
    private val json = Json { encodeDefaults = true }

    fun count(): Int = if (jsonl.exists()) jsonl.readLines().count { it.isNotBlank() } else 0

    fun append(s: Sample, a: Assessment): Int {
        jsonl.appendText(json.encodeToString(s) + "\n")
        if (!csv.exists()) csv.appendText(CsvFormat.HEADER + "\n")
        csv.appendText(CsvFormat.row(s, a) + "\n")
        return count()
    }
}

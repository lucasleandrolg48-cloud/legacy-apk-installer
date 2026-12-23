package br.legacyinstaller

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import br.legacyinstaller.core.*
import com.android.apksig.ApkVerifier
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.text.DateFormat
import java.util.Date

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            val system = isSystemInDarkTheme()
            var dark by rememberSaveable { mutableStateOf(system) }
            val colors = when {
                Build.VERSION.SDK_INT >= 31 && dark -> dynamicDarkColorScheme(this)
                Build.VERSION.SDK_INT >= 31 -> dynamicLightColorScheme(this)
                dark -> darkColorScheme()
                else -> lightColorScheme()
            }
            MaterialTheme(colorScheme = colors) { Screen(dark) { dark = !dark } }
        }
    }
}

private fun selectedFile(c: Context) = File(c.filesDir, "selecionado.apk")

private fun copyApk(c: Context, uri: Uri): String {
    var name = "arquivo.apk"
    c.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
        if (it.moveToFirst()) name = it.getString(0) ?: name
    }
    c.contentResolver.openInputStream(uri)!!.use { input ->
        selectedFile(c).outputStream().use { input.copyTo(it) }
    }
    return name
}

private fun device(c: Context) = Device(
    Build.VERSION.SDK_INT,
    Build.SUPPORTED_ABIS.toList(),
    c.packageManager.systemSharedLibraryNames.orEmpty().toSet()
)

/** Análise do conteúdo + verificação criptográfica + conflito com app instalado. */
private fun fullAnalysis(c: Context): Report {
    val apk = selectedFile(c)
    val report = Analyzer.analyze(apk, device(c))
    if (report.findings.any { it.category == Category.CORROMPIDO }) return report
    val extra = mutableListOf<Finding>()

    runCatching {
        ApkVerifier.Builder(apk).setMinCheckedPlatformVersion(Build.VERSION.SDK_INT).build().verify()
    }.onSuccess { v ->
        extra += if (v.isVerified) Finding(Severity.OK, Category.ASSINATURA, "Assinatura válida",
            "Verifica a integridade do arquivo, não a confiabilidade de quem o criou.")
        else Finding(Severity.BLOQUEIO, Category.ASSINATURA, "Assinatura inválida",
            v.errors.take(3).joinToString("\n"), "Obtenha o APK original. O app não re-assina arquivos.")
    }.onFailure {
        extra += Finding(Severity.AVISO, Category.ASSINATURA, "Assinatura não verificada",
            it.message.orEmpty(), "O Android fará a verificação na instalação.")
    }

    runCatching { c.packageManager.getPackageInfo(report.packageName, 0) }.getOrNull()?.let {
        if (it.longVersionCode > report.versionCode) extra += Finding(Severity.BLOQUEIO, Category.OUTRO,
            "Versão mais nova já instalada", "Instalada: ${it.versionName}.",
            "Desinstale a atual antes (os dados serão apagados).")
        else extra += Finding(Severity.AVISO, Category.OUTRO, "App já instalado",
            "Versão atual: ${it.versionName}. Se a assinatura for diferente, o Android recusará a atualização.")
    }
    return report.copy(findings = report.findings + extra)
}

private fun history(c: Context) = File(c.filesDir, "historico.txt")

private fun log(c: Context, text: String) {
    val line = DateFormat.getDateTimeInstance().format(Date()) + " — " + text.replace('\n', ' ')
    val old = history(c).takeIf { it.exists() }?.readLines().orEmpty()
    history(c).writeText((listOf(line) + old).take(50).joinToString("\n"))
}

@Composable
private fun Screen(dark: Boolean, toggle: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var name by rememberSaveable { mutableStateOf<String?>(null) }
    var report by remember { mutableStateOf<Report?>(null) }
    var busy by remember { mutableStateOf(false) }
    var status by rememberSaveable { mutableStateOf("") }
    var entries by remember { mutableStateOf(emptyList<String>()) }
    val result by InstallEvents.result.collectAsState()

    fun refresh() { entries = history(context).takeIf { it.exists() }?.readLines().orEmpty() }
    LaunchedEffect(Unit) { refresh() }
    LaunchedEffect(result) {
        result?.let {
            status = it
            busy = false
            log(context, "${report?.packageName ?: name}: $it")
            refresh()
            InstallEvents.result.value = null
        }
    }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) scope.launch {
            busy = true
            report = null
            status = ""
            runCatching { withContext(Dispatchers.IO) { copyApk(context, uri) } }
                .onSuccess { name = it }
                .onFailure { name = null; status = "Erro ao abrir o arquivo: ${it.message}" }
            busy = false
        }
    }

    fun analyze() = scope.launch {
        busy = true
        runCatching { withContext(Dispatchers.IO) { fullAnalysis(context) } }
            .onSuccess {
                report = it
                log(context, "${it.packageName}: " + if (it.blocked) "bloqueado" else "analisado")
                refresh()
            }
            .onFailure { status = "Erro na análise: ${it.message}" }
        busy = false
    }

    fun install(r: Report) {
        status = ""
        if (ShizukuInstall.permitted()) {
            busy = true
            runCatching {
                ShizukuInstall.install(selectedFile(context), r.needsBypass) { InstallEvents.result.value = it }
            }.onFailure { busy = false; status = "Falha no Shizuku: ${it.message}" }
        } else if (ShizukuInstall.running()) {
            rikka.shizuku.Shizuku.requestPermission(1)
            status = "Autorize o acesso no Shizuku e toque em Instalar novamente."
        } else if (r.needsBypass) {
            status = "O instalador normal vai recusar este APK. Inicie o Shizuku, ou rode no computador:\n" +
                "adb install --bypass-low-target-sdk-block \"$name\""
        } else if (!context.packageManager.canRequestPackageInstalls()) {
            status = "Permita instalar apps desta fonte e toque em Instalar novamente."
            context.startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${context.packageName}")))
        } else scope.launch {
            busy = true
            runCatching { withContext(Dispatchers.IO) { installNormal(context, selectedFile(context)) } }
                .onSuccess { status = "Aguardando a confirmação do Android…" }
                .onFailure { status = "Falha: ${it.message}" }
            busy = false
        }
    }

    Scaffold { padding ->
        Column(
            Modifier.padding(padding).padding(16.dp).fillMaxSize().verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text("Legacy APK Installer", style = MaterialTheme.typography.headlineSmall)
            TextButton(toggle) { Text(if (dark) "Usar tema claro" else "Usar tema escuro") }
            Text("Android API ${Build.VERSION.SDK_INT} · 32 bits: " +
                if (Build.SUPPORTED_32_BIT_ABIS.isEmpty()) "NÃO suportado" else "suportado")

            Button({ picker.launch(arrayOf("*/*")) }, Modifier.fillMaxWidth(), enabled = !busy) { Text("Selecionar APK") }
            name?.let { Text(it) }
            FilledTonalButton({ analyze() }, Modifier.fillMaxWidth(), enabled = !busy && name != null) {
                Text("Analisar compatibilidade")
            }
            Button({ report?.let { install(it) } }, Modifier.fillMaxWidth(),
                enabled = !busy && report?.blocked == false) { Text("Instalar aplicativo") }
            if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
            if (status.isNotEmpty()) SelectionContainer { Text(status) }

            report?.let { r ->
                Text("Relatório", style = MaterialTheme.typography.titleLarge)
                Text("${r.packageName} ${r.versionName}\nminSdk ${r.minSdk} · targetSdk ${r.targetSdk}\n" +
                    "Arquiteturas: ${r.abis.joinToString().ifEmpty { "independente" }}")
                r.findings.forEach { f ->
                    ElevatedCard(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(12.dp)) {
                            Text("${f.severity} · ${f.category}", style = MaterialTheme.typography.labelSmall,
                                color = if (f.severity == Severity.BLOQUEIO) MaterialTheme.colorScheme.error
                                else MaterialTheme.colorScheme.primary)
                            Text(f.title, style = MaterialTheme.typography.titleMedium)
                            Text(f.detail)
                            if (f.solution.isNotEmpty()) Text("Solução: ${f.solution}")
                        }
                    }
                }
            }

            if (entries.isNotEmpty()) {
                Text("Histórico", style = MaterialTheme.typography.titleLarge)
                entries.forEach { Text(it, style = MaterialTheme.typography.bodySmall) }
                TextButton({ history(context).delete(); refresh() }) { Text("Limpar histórico") }
            }
        }
    }
}

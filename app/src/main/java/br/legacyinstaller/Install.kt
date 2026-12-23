package br.legacyinstaller

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.os.IBinder
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.flow.MutableStateFlow
import rikka.shizuku.Shizuku
import java.io.File
import kotlin.system.exitProcess

/** Resultado da instalação, observado pela tela. */
object InstallEvents {
    val result = MutableStateFlow<String?>(null)
}

fun explain(status: Int, message: String): String {
    val m = message.uppercase()
    val reason = when {
        "DEPRECATED_SDK" in m -> "targetSdk antigo bloqueado. Use o Shizuku ou ADB."
        "NO_MATCHING_ABIS" in m -> "Arquitetura não suportada por este sistema."
        "OLDER_SDK" in m -> "O APK exige um Android mais novo."
        "UPDATE_INCOMPATIBLE" in m -> "Já existe o app com outra assinatura. Desinstale-o antes (apaga os dados)."
        "VERSION_DOWNGRADE" in m -> "Há uma versão mais nova instalada."
        "CERTIFICATE" in m || "SIGNATURE" in m -> "Assinatura inválida. Obtenha o APK original."
        "MISSING_SHARED_LIBRARY" in m -> "Falta uma biblioteca do sistema."
        "MISSING_SPLIT" in m -> "Faltam partes do aplicativo (split APK)."
        "INSUFFICIENT_STORAGE" in m || status == PackageInstaller.STATUS_FAILURE_STORAGE -> "Espaço insuficiente."
        "VERIFICATION" in m || "VERIFIER" in m || status == PackageInstaller.STATUS_FAILURE_BLOCKED ->
            "Bloqueado por política do sistema (Play Protect, verificação de desenvolvedor ou administrador). " +
                "Confira o aviso do Android; não instale se a origem não for confiável."
        status == PackageInstaller.STATUS_FAILURE_ABORTED -> "Instalação cancelada."
        status == PackageInstaller.STATUS_FAILURE_INVALID -> "APK inválido ou corrompido."
        else -> "A instalação falhou."
    }
    return "$reason\n$message"
}

/** Instalação padrão, com confirmação do usuário. */
fun installNormal(context: Context, apk: File) {
    val installer = context.packageManager.packageInstaller
    val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
    val id = installer.createSession(params)
    try {
        installer.openSession(id).use { session ->
            session.openWrite("base.apk", 0, apk.length()).use { out ->
                apk.inputStream().use { it.copyTo(out) }
                session.fsync(out)
            }
            val pending = PendingIntent.getBroadcast(
                context, id, Intent(context, InstallReceiver::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
            )
            session.commit(pending.intentSender)
        }
    } catch (e: Exception) {
        runCatching { installer.abandonSession(id) }
        throw e
    }
}

class InstallReceiver : BroadcastReceiver() {
    @Suppress("DEPRECATION")
    override fun onReceive(context: Context, intent: Intent) {
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, -999)
        val message = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE).orEmpty()
        when (status) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                val confirm = intent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT) ?: return
                runCatching { context.startActivity(confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                    .onFailure { InstallEvents.result.value = "Não foi possível abrir a confirmação: ${it.message}" }
            }
            PackageInstaller.STATUS_SUCCESS -> InstallEvents.result.value = "Instalado com sucesso."
            else -> InstallEvents.result.value = explain(status, message)
        }
    }
}

/** Roda no processo do Shizuku, com as permissões do shell (mesmas do ADB). */
class InstallService : IInstallService.Stub() {
    override fun install(apk: ParcelFileDescriptor, size: Long, bypassTargetSdk: Boolean): String {
        val cmd = mutableListOf("pm", "install", "-r")
        if (bypassTargetSdk) cmd += "--bypass-low-target-sdk-block"
        cmd += listOf("-S", size.toString())
        val process = ProcessBuilder(cmd).redirectErrorStream(true).start()
        try {
            ParcelFileDescriptor.AutoCloseInputStream(apk).use { input ->
                process.outputStream.use { input.copyTo(it) }
            }
        } catch (_: java.io.IOException) {
            // o pm encerrou antes; a saída abaixo explica o motivo
        }
        val output = process.inputStream.bufferedReader().readText().trim()
        process.waitFor()
        return output
    }

    override fun destroy() {
        exitProcess(0)
    }
}

object ShizukuInstall {
    fun running() = runCatching { Shizuku.pingBinder() }.getOrDefault(false)

    fun permitted() = running() && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED

    fun install(apk: File, bypass: Boolean, done: (String) -> Unit) {
        val args = Shizuku.UserServiceArgs(
            ComponentName(BuildConfig.APPLICATION_ID, InstallService::class.java.name)
        ).daemon(false).processNameSuffix("installer").version(BuildConfig.VERSION_CODE)

        val connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName, binder: IBinder) {
                val connection = this
                Thread {
                    val text = try {
                        val service = IInstallService.Stub.asInterface(binder)
                        val output = ParcelFileDescriptor.open(apk, ParcelFileDescriptor.MODE_READ_ONLY).use {
                            service.install(it, apk.length(), bypass)
                        }
                        if (output.startsWith("Success")) "Instalado com sucesso."
                        else explain(PackageInstaller.STATUS_FAILURE, output)
                    } catch (e: Exception) {
                        "Falha no Shizuku: ${e.message}"
                    }
                    runCatching { Shizuku.unbindUserService(args, connection, true) }
                    done(text)
                }.start()
            }

            override fun onServiceDisconnected(name: ComponentName) {}
        }
        Shizuku.bindUserService(args, connection)
    }
}

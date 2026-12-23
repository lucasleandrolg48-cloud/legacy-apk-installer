package br.legacyinstaller.core

import java.io.File
import java.util.zip.ZipFile

data class Device(
    val sdk: Int,
    val abis: List<String>,
    val libraries: Set<String> = emptySet(),
)

enum class Severity { OK, AVISO, CONTORNAVEL, BLOQUEIO }
enum class Category { TARGET_SDK, ARQUITETURA, SEM_32_BITS, API, BIBLIOTECAS, ASSINATURA, CORROMPIDO, POLITICA, OUTRO }

data class Finding(
    val severity: Severity,
    val category: Category,
    val title: String,
    val detail: String,
    val solution: String = "",
)

data class Report(
    val packageName: String,
    val versionName: String,
    val versionCode: Long,
    val minSdk: Int,
    val targetSdk: Int,
    val abis: List<String>,
    val findings: List<Finding>,
) {
    val blocked get() = findings.any { it.severity == Severity.BLOQUEIO }
    val needsBypass get() = findings.any { it.category == Category.TARGET_SDK && it.severity == Severity.CONTORNAVEL }
}

object Analyzer {
    /** targetSdk mínimo aceito pelo instalador normal em cada versão do Android. */
    fun minTarget(sdk: Int) = when {
        sdk >= 35 -> 24
        sdk == 34 -> 23
        else -> 0
    }

    private val ndkLibs = setOf(
        "libc.so", "libm.so", "libdl.so", "liblog.so", "libz.so", "libandroid.so", "libEGL.so",
        "libGLESv1_CM.so", "libGLESv2.so", "libGLESv3.so", "libOpenSLES.so", "libOpenMAXAL.so",
        "libjnigraphics.so", "libstdc++.so", "libvulkan.so", "libaaudio.so", "libmediandk.so",
        "libcamera2ndk.so", "libnativewindow.so", "libsync.so", "libneuralnetworks.so",
        "libamidi.so", "libbinder_ndk.so", "libicu.so"
    )

    fun analyze(apk: File, device: Device): Report {
        val zip = try {
            ZipFile(apk)
        } catch (e: Exception) {
            return broken("O arquivo não é um ZIP/APK válido: ${e.message}")
        }
        return zip.use {
            try {
                inspect(it, device)
            } catch (e: Exception) {
                broken("Não foi possível ler o conteúdo: ${e.message}")
            }
        }
    }

    private fun broken(why: String) = Report(
        "?", "?", 0, 0, 0, emptyList(),
        listOf(Finding(Severity.BLOQUEIO, Category.CORROMPIDO, "APK corrompido", why,
            "Baixe o arquivo novamente de uma fonte confiável. Pacotes .apks, .xapk e .apkm não são APKs simples."))
    )

    private fun inspect(zip: ZipFile, device: Device): Report {
        val entry = zip.getEntry("AndroidManifest.xml") ?: return broken("Falta o AndroidManifest.xml.")
        val xml = Axml.parse(zip.getInputStream(entry).use { it.readBytes() })
        val manifest = xml.first { it.tag == "manifest" }.attrs
        val sdkTag = xml.firstOrNull { it.tag == "uses-sdk" }?.attrs.orEmpty()
        // Um codinome de prévia (texto) equivale a uma versão futura.
        fun sdk(key: String, default: Int) = when (val v = sdkTag[key]) {
            null -> default
            is Int -> v
            else -> v.toString().toIntOrNull() ?: 10000
        }
        val min = sdk("minSdkVersion", 1)
        val target = sdk("targetSdkVersion", min)

        val libs = zip.entries().asSequence()
            .filter { it.name.startsWith("lib/") && it.name.endsWith(".so") && it.name.count { c -> c == '/' } == 2 }
            .groupBy { it.name.split('/')[1] }
        val abis = libs.keys.sorted()
        val f = mutableListOf<Finding>()

        if (min > device.sdk) f += Finding(Severity.BLOQUEIO, Category.API,
            "APK incompatível com a versão do Android",
            "Exige API $min; este aparelho tem API ${device.sdk}.",
            "Procure uma versão mais antiga do app.")

        if (target < minTarget(device.sdk)) f += Finding(Severity.CONTORNAVEL, Category.TARGET_SDK,
            "Aplicativo direcionado a uma versão antiga do SDK",
            "targetSdkVersion $target; o instalador normal exige pelo menos ${minTarget(device.sdk)}.",
            "Instale via Shizuku (botão Instalar) ou por ADB com --bypass-low-target-sdk-block.")

        var chosen: String? = null
        if (abis.isEmpty()) {
            f += Finding(Severity.OK, Category.ARQUITETURA, "Sem bibliotecas nativas",
                "O app não depende da arquitetura do processador.")
        } else {
            chosen = device.abis.firstOrNull { it in abis }
                ?: "armeabi".takeIf { "armeabi" in abis && "armeabi-v7a" in device.abis }
            val is32Only = abis.all { it == "armeabi" || it == "armeabi-v7a" }
            when {
                chosen != null -> f += Finding(Severity.OK, Category.ARQUITETURA, "Arquitetura compatível",
                    "Será usada a biblioteca $chosen.")
                is32Only && device.abis.none { it.startsWith("armeabi") } -> f += Finding(
                    Severity.BLOQUEIO, Category.SEM_32_BITS,
                    "Arquitetura ARMv7 não suportada pelo dispositivo",
                    "O sistema não tem ambiente de 32 bits (ABIs: ${device.abis.joinToString()}).",
                    "Não há solução sem mudar o sistema operacional. Procure uma versão arm64-v8a do app.")
                else -> f += Finding(Severity.BLOQUEIO, Category.ARQUITETURA, "Arquitetura incompatível",
                    "O APK traz ${abis.joinToString()}; o aparelho aceita ${device.abis.joinToString()}.",
                    "Procure o APK da arquitetura do seu aparelho.")
            }
        }

        if (chosen != null) checkLibs(zip, libs.getValue(chosen).map { it.name }, chosen, device, f)

        val missing = xml.filter { it.tag == "uses-library" && it.attrs["required"] != false }
            .mapNotNull { it.attrs["name"] as? String }
            .filter { it !in device.libraries }
        if (device.libraries.isNotEmpty() && missing.isNotEmpty()) f += Finding(Severity.BLOQUEIO, Category.BIBLIOTECAS,
            "Biblioteca do sistema ausente", missing.joinToString(),
            "Esse app depende de um recurso que este aparelho não oferece.")

        val split = xml.any { it.attrs["isSplitRequired"] == true } || manifest["requiredSplitTypes"] != null
        if (split) f += Finding(Severity.BLOQUEIO, Category.BIBLIOTECAS, "Faltam partes do aplicativo (split APK)",
            "Este é só o APK base de um pacote dividido.", "Obtenha o APK universal.")

        if (target < 29) f += Finding(Severity.AVISO, Category.API, "Possíveis problemas em execução",
            "Apps com targetSdk $target podem falhar com regras atuais de armazenamento e permissões.",
            "Depois de instalar, revise as permissões nas configurações do app.")

        return Report(
            manifest["package"]?.toString() ?: "?",
            manifest["versionName"]?.toString() ?: "?",
            (manifest["versionCode"] as? Int)?.toLong() ?: 0L,
            min, target, abis, f
        )
    }

    private fun checkLibs(zip: ZipFile, names: List<String>, abi: String, device: Device, f: MutableList<Finding>) {
        val bundled = names.map { it.substringAfterLast('/') }.toSet()
        val missing = sortedSetOf<String>()
        for (name in names) {
            val e = zip.getEntry(name)
            if (e.size > 200L * 1024 * 1024) continue
            val elf = Elf.parse(zip.getInputStream(e).use { it.readBytes() })
            val want64 = abi == "arm64-v8a" || abi == "x86_64"
            if (elf != null && elf.is64 != want64) {
                f += Finding(Severity.BLOQUEIO, Category.ARQUITETURA, "Biblioteca em pasta errada",
                    "$name não corresponde a $abi. Renomear pastas não converte o código.",
                    "Obtenha um APK original e íntegro.")
                return
            }
            elf?.needed?.filterTo(missing) { it !in bundled && it !in ndkLibs && it !in device.libraries }
        }
        if (missing.isNotEmpty()) f += Finding(Severity.AVISO, Category.BIBLIOTECAS, "Bibliotecas nativas ausentes",
            missing.joinToString() + " não estão no APK nem na lista pública do Android.",
            "O app pode instalar e fechar ao abrir. Procure uma versão completa ou mais nova.")
    }
}

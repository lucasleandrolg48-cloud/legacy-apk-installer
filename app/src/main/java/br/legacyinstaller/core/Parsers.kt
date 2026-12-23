package br.legacyinstaller.core

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Elemento do AndroidManifest binário. */
data class Element(val tag: String, val attrs: Map<String, Any>)

/** Leitor mínimo do XML binário (AXML) do Android. */
object Axml {
    private val ids = mapOf(
        0x01010003 to "name", 0x0101020c to "minSdkVersion", 0x01010270 to "targetSdkVersion",
        0x0101021b to "versionCode", 0x0101021c to "versionName", 0x0101028e to "required",
        0x01010591 to "isSplitRequired"
    )

    fun parse(data: ByteArray): List<Element> {
        val b = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)
        require(data.size > 8 && b.getShort(0).toInt() == 0x0003) { "Manifesto não é XML binário" }
        var strings = emptyList<String>()
        var resIds = IntArray(0)
        val out = mutableListOf<Element>()
        var pos = 8
        while (pos + 8 <= data.size) {
            val type = b.getShort(pos).toInt() and 0xffff
            val header = b.getShort(pos + 2).toInt() and 0xffff
            val size = b.getInt(pos + 4)
            require(size >= 8 && size <= data.size - pos) { "Manifesto corrompido" }
            when (type) {
                0x0001 -> strings = stringPool(b, pos)
                0x0180 -> resIds = IntArray((size - header) / 4) { b.getInt(pos + header + it * 4) }
                0x0102 -> {
                    val ext = pos + header
                    val tag = strings[b.getInt(ext + 4)]
                    val start = b.getShort(ext + 8).toInt()
                    val each = b.getShort(ext + 10).toInt()
                    val count = b.getShort(ext + 12).toInt()
                    val attrs = HashMap<String, Any>()
                    for (i in 0 until count) {
                        val a = ext + start + i * each
                        val nameIdx = b.getInt(a + 4)
                        val name = ids[resIds.getOrNull(nameIdx)] ?: strings[nameIdx]
                        val raw = b.getInt(a + 8)
                        val dataType = data[a + 15].toInt() and 0xff
                        val value = b.getInt(a + 16)
                        attrs[name] = when {
                            raw >= 0 -> strings[raw]
                            dataType == 0x03 -> strings[value]
                            dataType == 0x12 -> value != 0
                            else -> value
                        }
                    }
                    out += Element(tag, attrs)
                }
            }
            pos += size
        }
        return out
    }

    private fun stringPool(b: ByteBuffer, pos: Int): List<String> {
        val count = b.getInt(pos + 8)
        val utf8 = b.getInt(pos + 16) and 0x100 != 0
        val start = pos + b.getInt(pos + 20)
        val header = b.getShort(pos + 2).toInt()
        return List(count) { i ->
            var p = start + b.getInt(pos + header + i * 4)
            fun u8(): Int = b.get(p++).toInt() and 0xff
            if (utf8) {
                if (u8() and 0x80 != 0) p++ // tamanho em UTF-16 (ignorado)
                var len = u8()
                if (len and 0x80 != 0) len = ((len and 0x7f) shl 8) or u8()
                String(ByteArray(len) { b.get(p + it) }, Charsets.UTF_8)
            } else {
                var len = b.getShort(p).toInt() and 0xffff
                p += 2
                if (len and 0x8000 != 0) {
                    len = ((len and 0x7fff) shl 16) or (b.getShort(p).toInt() and 0xffff)
                    p += 2
                }
                String(CharArray(len) { b.getShort(p + it * 2).toInt().toChar() })
            }
        }
    }
}

/** Informações de uma biblioteca nativa ELF. */
data class Elf(val is64: Boolean, val machine: Int, val needed: List<String>) {
    companion object {
        const val ARM = 40
        const val AARCH64 = 183

        fun parse(d: ByteArray): Elf? {
            if (d.size < 52 || d[0] != 0x7f.toByte() || d[1] != 'E'.code.toByte() ||
                d[2] != 'L'.code.toByte() || d[3] != 'F'.code.toByte()) return null
            val is64 = d[4].toInt() == 2
            val b = ByteBuffer.wrap(d).order(ByteOrder.LITTLE_ENDIAN)
            val machine = b.getShort(18).toInt()
            val needed = runCatching { needed(d, b, is64) }.getOrDefault(emptyList())
            return Elf(is64, machine, needed)
        }

        private fun needed(d: ByteArray, b: ByteBuffer, is64: Boolean): List<String> {
            fun word(at: Int): Long = if (is64) b.getLong(at) else b.getInt(at).toLong() and 0xffffffffL
            val phoff = word(if (is64) 32 else 28).toInt()
            val phsize = b.getShort(if (is64) 54 else 42).toInt()
            val phnum = b.getShort(if (is64) 56 else 44).toInt()
            val loads = mutableListOf<Triple<Long, Long, Long>>() // vaddr, offset, tamanho
            var dyn = -1
            var dynSize = 0
            for (i in 0 until phnum) {
                val p = phoff + i * phsize
                val offset = word(p + if (is64) 8 else 4)
                val vaddr = word(p + if (is64) 16 else 8)
                val filesz = word(p + if (is64) 32 else 16)
                when (b.getInt(p)) {
                    1 -> loads += Triple(vaddr, offset, filesz)
                    2 -> { dyn = offset.toInt(); dynSize = filesz.toInt() }
                }
            }
            if (dyn < 0) return emptyList()
            val step = if (is64) 16 else 8
            val names = mutableListOf<Long>()
            var strtab = 0L
            var p = dyn
            while (p + step <= minOf(dyn + dynSize, d.size)) {
                val tag = word(p)
                val value = word(p + step / 2)
                if (tag == 0L) break
                if (tag == 1L) names += value
                if (tag == 5L) strtab = value
                p += step
            }
            val load = loads.firstOrNull { strtab >= it.first && strtab < it.first + it.third }
                ?: return emptyList()
            val base = (load.second + strtab - load.first).toInt()
            return names.map { n ->
                var end = base + n.toInt()
                val from = end
                while (end < d.size && d[end] != 0.toByte()) end++
                String(d, from, end - from)
            }
        }
    }
}

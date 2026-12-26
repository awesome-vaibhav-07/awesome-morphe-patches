package app.morphe.patches.all.misc.icon

import app.morphe.patcher.patch.booleanOption
import app.morphe.patcher.patch.patch
import app.morphe.patcher.patch.resourceXml
import app.morphe.patcher.patch.resourceXmlOrNull
import app.morphe.patcher.patch.stringOption
import app.morphe.patcher.xml.XmlElement
import java.util.logging.Logger

@Suppress("unused")
val changeAppIconPatch = patch(
    name = "Change app icon & label",
    description = "Customizes the adaptive launcher icon theme (background color preset or custom hex + optional vector foreground tint) and optionally changes the app label on the home screen.",
    default = false,
) {
    category("Cloning & Identity")

    val presetOption = stringOption(
        key = "iconPreset",
        default = "cobalt",
        values = IconPresets.buildOptionValues(),
        title = "Icon theme preset",
        description = "Applies a built-in adaptive icon color theme (works on Android 8+ adaptive icons without external image files).",
        required = true,
        validator = { it != null && IconPresets.ALL.any { p -> p.key == it.trim().lowercase() } },
    )

    val customBgOption = stringOption(
        key = "customBackgroundColor",
        default = "",
        title = "Custom background color (optional)",
        description = "Hex color (#RRGGBB or #AARRGGBB) overriding the preset background color.",
        required = false,
        validator = { IconPresets.isValidHexOrBlank(it) },
    )

    val tintFgOption = booleanOption(
        key = "tintForegroundVector",
        default = false,
        title = "Tint foreground vector paths",
        description = "Applies the preset/custom foreground tint to vector adaptive icon foreground drawables (best for single-color logos).",
        required = false,
    )

    val customFgOption = stringOption(
        key = "customForegroundColor",
        default = "",
        title = "Custom foreground tint (optional)",
        description = "Hex color (#RRGGBB or #AARRGGBB) used when Tint foreground vector paths is enabled.",
        required = false,
        validator = { IconPresets.isValidHexOrBlank(it) },
    )

    val customLabelOption = stringOption(
        key = "customAppName",
        default = "",
        title = "Custom app name / label (optional)",
        description = "Replaces the app's launcher label in AndroidManifest.xml (and referenced @string resource if needed).",
        required = false,
    )

    execute {
        val logger = Logger.getLogger("ChangeAppIconPatch")
        val preset = IconPresets.resolve(presetOption.value)
        val bgHex = customBgOption.value?.trim()?.takeIf { it.isNotEmpty() } ?: preset.backgroundHex
        val fgHex = customFgOption.value?.trim()?.takeIf { it.isNotEmpty() } ?: preset.foregroundTintHex
        val tintFg = tintFgOption.value == true
        val newLabel = customLabelOption.value?.trim().orEmpty()

        val iconRefs = LinkedHashSet<String>()
        var labelChanged = false
        var bgUpdated = 0
        var fgUpdated = 0

        // 1. Discover launcher icon resources & optionally update app label.
        resourceXml("AndroidManifest.xml").use { manifest ->
            val app = manifest.root.elements("application").firstOrNull() ?: return@use
            app.attribute("android:icon")?.let { if (it.startsWith("@mipmap/") || it.startsWith("@drawable/")) iconRefs.add(it) }
            app.attribute("android:roundIcon")?.let { if (it.startsWith("@mipmap/") || it.startsWith("@drawable/")) iconRefs.add(it) }

            if (newLabel.isNotEmpty()) {
                val existingLabel = app.attribute("android:label")
                app.setAttribute("android:label", newLabel)
                labelChanged = true
                logger.info("Updated app label: \"$existingLabel\" -> \"$newLabel\"")
            }
        }

        // Add standard adaptive launcher icon filenames as fallbacks.
        val adaptivePaths = LinkedHashSet<String>()
        for (ref in iconRefs) {
            val type = ref.substringAfter("@").substringBefore("/")
            val name = ref.substringAfter("/")
            if (type == "mipmap") {
                adaptivePaths.add("res/mipmap-anydpi-v26/$name.xml")
            } else if (type == "drawable") {
                adaptivePaths.add("res/drawable/$name.xml")
                adaptivePaths.add("res/drawable-v24/$name.xml")
            }
        }
        adaptivePaths.add("res/mipmap-anydpi-v26/ic_launcher.xml")
        adaptivePaths.add("res/mipmap-anydpi-v26/ic_launcher_round.xml")

        val colorUpdates = LinkedHashMap<String, String>()
        val drawableBgTargets = LinkedHashSet<String>()
        val drawableFgTargets = LinkedHashSet<String>()

        if (!bgHex.isNullOrEmpty() || (tintFg && !fgHex.isNullOrEmpty())) {
            for (path in adaptivePaths) {
                resourceXmlOrNull(path)?.use { xml ->
                    if (xml.root.tag != "adaptive-icon") return@use

                    if (!bgHex.isNullOrEmpty()) {
                        for (bg in xml.root.elements("background")) {
                            val draw = bg.attribute("android:drawable") ?: continue
                            when {
                                draw.startsWith("@color/") -> {
                                    colorUpdates[draw.removePrefix("@color/")] = bgHex
                                    bgUpdated++
                                }
                                draw.startsWith("@drawable/") -> {
                                    drawableBgTargets.add(draw.removePrefix("@drawable/"))
                                }
                                else -> {
                                    bg.setAttribute("android:drawable", bgHex)
                                    bgUpdated++
                                }
                            }
                        }
                    }

                    if (tintFg && !fgHex.isNullOrEmpty()) {
                        for (fg in xml.root.elements("foreground")) {
                            val draw = fg.attribute("android:drawable") ?: continue
                            if (draw.startsWith("@drawable/")) {
                                drawableFgTargets.add(draw.removePrefix("@drawable/"))
                            }
                        }
                    }
                }
            }
        }

        // 2. Apply background color updates in res/values/colors.xml.
        if (colorUpdates.isNotEmpty()) {
            resourceXmlOrNull("res/values/colors.xml")?.use { colorsXml ->
                for (el in colorsXml.elements("color")) {
                    val name = el.attribute("name") ?: continue
                    val targetHex = colorUpdates[name] ?: continue
                    el.text = targetHex
                    logger.info("Updated @color/$name -> $targetHex")
                }
            }
        }

        // 3. Apply background color to <shape>/<vector> background drawables referenced by adaptive-icon.
        if (!bgHex.isNullOrEmpty()) {
            for (name in drawableBgTargets) {
                for (folder in listOf("res/drawable", "res/drawable-v24")) {
                    resourceXmlOrNull("$folder/$name.xml")?.use { drawXml ->
                        when (drawXml.root.tag) {
                            "shape" -> {
                                val solid = drawXml.root.elements("solid").firstOrNull()
                                if (solid != null) {
                                    solid.setAttribute("android:color", bgHex)
                                } else {
                                    drawXml.root.appendChild("solid") {
                                        setAttribute("android:color", bgHex)
                                    }
                                }
                                bgUpdated++
                            }
                            "vector" -> {
                                tintVectorPaths(drawXml.root, bgHex)
                                bgUpdated++
                            }
                            "color" -> {
                                drawXml.root.setAttribute("android:color", bgHex)
                                bgUpdated++
                            }
                        }
                    }
                }
            }
        }

        // 4. Optional foreground vector tinting.
        if (tintFg && !fgHex.isNullOrEmpty()) {
            for (name in drawableFgTargets) {
                for (folder in listOf("res/drawable", "res/drawable-v24")) {
                    resourceXmlOrNull("$folder/$name.xml")?.use { drawXml ->
                        if (drawXml.root.tag == "vector") {
                            fgUpdated += tintVectorPaths(drawXml.root, fgHex)
                        }
                    }
                }
            }
        }

        logger.info(
            "App icon/label patch finished: preset=${preset.key}, bgUpdated=$bgUpdated, " +
                "fgPathsTinted=$fgUpdated, labelChanged=$labelChanged."
        )
        if (bgUpdated == 0 && fgUpdated == 0 && !labelChanged && preset.key != "keep") {
            logger.warning(
                "No adaptive-icon XML was found in res/mipmap-anydpi-v26/. " +
                    "This app may use legacy PNG launcher icons only; try setting a custom app name or check icon resources."
            )
        }
    }
}

private fun tintVectorPaths(element: XmlElement, hexColor: String): Int {
    var count = 0
    for (path in element.elements("path")) {
        if (!path.attribute("android:fillColor").isNullOrEmpty()) {
            path.setAttribute("android:fillColor", hexColor)
            count++
        }
        if (!path.attribute("android:strokeColor").isNullOrEmpty()) {
            path.setAttribute("android:strokeColor", hexColor)
            count++
        }
    }
    for (group in element.elements("group")) {
        count += tintVectorPaths(group, hexColor)
    }
    return count
}

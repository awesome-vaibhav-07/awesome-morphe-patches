package app.morphe.patches.all.misc.icon

data class IconPreset(
    val key: String,
    val label: String,
    val backgroundHex: String?,
    val foregroundTintHex: String?,
)

object IconPresets {
    private val HEX_COLOR_REGEX = Regex("^#([0-9a-fA-F]{6}|[0-9a-fA-F]{8})$")

    val ALL: List<IconPreset> = listOf(
        IconPreset("keep", "Keep original (custom colors/label only)", null, null),
        IconPreset("cobalt", "Liquid Glass Cobalt", "#1B2A4A", "#7AA2FF"),
        IconPreset("amoled", "AMOLED Midnight", "#000000", "#E2E8F0"),
        IconPreset("emerald", "Emerald Privacy", "#0E3B2E", "#3DD598"),
        IconPreset("amber", "Sunset Amber", "#3F1F0B", "#F6B756"),
        IconPreset("crimson", "Crimson Clone", "#3B0D14", "#FF7B82"),
        IconPreset("violet", "Violet Stealth", "#23153C", "#B392F0"),
        IconPreset("slate", "Slate Minimal", "#1E242B", "#CBD5E1"),
    )

    private val BY_KEY = ALL.associateBy { it.key }

    fun resolve(key: String?): IconPreset = BY_KEY[key?.trim()?.lowercase()] ?: ALL.first()

    fun isValidHexOrBlank(value: String?): Boolean {
        val trimmed = value?.trim().orEmpty()
        return trimmed.isEmpty() || HEX_COLOR_REGEX.matches(trimmed)
    }

    fun buildOptionValues(): Map<String, String> =
        ALL.associateTo(LinkedHashMap()) { it.label to it.key }
}

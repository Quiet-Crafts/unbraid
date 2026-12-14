package app.unbraid.vpn

internal fun Compiler.Input.engineConfig(lookup: (String, String) -> List<String> = { _, _ -> emptyList() }) = Compiler.forEngine(this, lookup)

internal fun String.forEngineStart() = this

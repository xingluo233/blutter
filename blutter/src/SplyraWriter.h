#pragma once
#include "DartApp.h"
#include <ostream>

// Generates a Splyra Lua hook script for the target libapp.so.
// Unlike the Frida template, the generated script embeds:
//   - per-class field names/offsets, so dumped objects show field names
//   - a compact function symbol table, so functions can be hooked by name
class SplyraWriter
{
public:
	explicit SplyraWriter(DartApp& app) : app(app) {}

	// withSyms: embed the function name -> offset table (disable for a smaller script)
	void Create(const char* filename, bool withSyms = true);

private:
	void writeClasses(std::ostream& of);
	void writeSymbols(std::ostream& of);

	DartApp& app;
};

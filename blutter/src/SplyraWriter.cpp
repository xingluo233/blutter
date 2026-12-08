#include "pch.h"
#include "SplyraWriter.h"
#include <fstream>
#include <filesystem>
#include <unordered_map>

#ifndef SPYLRA_TEMPLATE_DIR
#define SPYLRA_TEMPLATE_DIR FRIDA_TEMPLATE_DIR
#endif

// Write a Lua string literal. Non-printable / non-ASCII bytes are emitted as
// fixed width \ddd escapes (Lua reads at most 3 digits, so \1 followed by '2'
// would otherwise be ambiguous).
static void writeLuaString(std::ostream& of, const std::string& s)
{
	of << '"';
	for (unsigned char c : s) {
		switch (c) {
		case '"':  of << "\\\""; break;
		case '\\': of << "\\\\"; break;
		case '\n': of << "\\n"; break;
		case '\r': of << "\\r"; break;
		case '\t': of << "\\t"; break;
		default:
			if (c < 0x20 || c >= 0x7f) {
				of << std::format("\\{:03d}", (int)c);
			}
			else {
				of << (char)c;
			}
		}
	}
	of << '"';
}

void SplyraWriter::Create(const char* filename, bool withSyms)
{
	std::filesystem::copy_file(SPYLRA_TEMPLATE_DIR "/splyra.template.lua", filename,
		std::filesystem::copy_options::overwrite_existing);

	std::ofstream of(filename, std::ios_base::app);

	of << "\n-- ===================================================================\n";
	of << "-- B(l)utter generated data (do not edit)\n";
	of << "-- ===================================================================\n";
	of << "ClassIdTagPos = " << kUntaggedObjectClassIdTagPos << "\n";
	of << std::format("ClassIdTagMask = {:#x}\n", (1 << dart::UntaggedObject::kClassIdTagSize) - 1);

	of << "NumPredefinedCids = " << dart::kNumPredefinedCids << "\n";
	of << "CidObject = " << dart::kInstanceCid << "\n";
	of << "CidNull = " << dart::kNullCid << "\n";
	of << "CidSmi = " << dart::kSmiCid << "\n";
	of << "CidMint = " << dart::kMintCid << "\n";
	of << "CidDouble = " << dart::kDoubleCid << "\n";
	of << "CidBool = " << dart::kBoolCid << "\n";
	of << "CidString = " << dart::kOneByteStringCid << "\n";
	of << "CidTwoByteString = " << dart::kTwoByteStringCid << "\n";
	of << "CidArray = " << dart::kArrayCid << "\n";
	of << "CidImmutableArray = " << dart::kImmutableArrayCid << "\n";
	of << "CidGrowableArray = " << dart::kGrowableObjectArrayCid << "\n";
	of << "CidSet = " << dart::kSetCid << "\n";
	of << "CidMap = " << dart::kMapCid << "\n";
	of << "CidClosure = " << dart::kClosureCid << "\n";
	of << "CidUint8Array = " << dart::kTypedDataUint8ArrayCid << "\n";
	of << "CidInt8Array = " << dart::kTypedDataInt8ArrayCid << "\n";
	of << "CidUint16Array = " << dart::kTypedDataUint16ArrayCid << "\n";
	of << "CidInt16Array = " << dart::kTypedDataInt16ArrayCid << "\n";
	of << "CidUint32Array = " << dart::kTypedDataUint32ArrayCid << "\n";
	of << "CidInt32Array = " << dart::kTypedDataInt32ArrayCid << "\n";
	of << "CidUint64Array = " << dart::kTypedDataUint64ArrayCid << "\n";
	of << "CidInt64Array = " << dart::kTypedDataInt64ArrayCid << "\n";

	writeClasses(of);
	if (withSyms)
		writeSymbols(of);
}

void SplyraWriter::writeClasses(std::ostream& of)
{
	const auto typedLen = AOT_TypedDataBase_length_offset;
	const auto typedData = dart::UntaggedTypedData::payload_offset();

	for (auto dartCls : app.classes) {
		if (!dartCls)
			continue;

		of << "Classes[" << dartCls->Id() << "]={";
		of << "id=" << dartCls->Id() << ",name=";
		writeLuaString(of, dartCls->Name());

		if (dartCls->Id() < dart::kNumPredefinedCids) {
			switch (dartCls->Id()) {
			case dart::kBoolCid:
				// value_ offset in raw_object.h is inaccessible, use the instance size like the Frida writer
				of << ",valOffset=" << AOT_Instance_InstanceSize;
				break;
			case dart::kMintCid:
				of << ",valOffset=" << AOT_Mint_value_offset;
				break;
			case dart::kDoubleCid:
				of << ",valOffset=" << AOT_Double_value_offset;
				break;
			case dart::kOneByteStringCid:
				of << ",lenOffset=" << AOT_String_length_offset;
				of << ",dataOffset=" << AOT_OneByteString_data_offset;
				break;
			case dart::kTwoByteStringCid:
				of << ",lenOffset=" << AOT_String_length_offset;
				of << ",dataOffset=" << AOT_TwoByteString_data_offset;
				break;
			case dart::kArrayCid:
			case dart::kImmutableArrayCid:
				of << ",lenOffset=" << AOT_Array_length_offset;
				of << ",dataOffset=" << AOT_Array_data_offset;
				of << ",typeOffset=" << AOT_Array_type_arguments_offset;
				break;
			case dart::kGrowableObjectArrayCid:
				of << ",lenOffset=" << AOT_GrowableObjectArray_length_offset;
				of << ",dataOffset=" << AOT_GrowableObjectArray_data_offset;
				break;
			case dart::kSetCid:
			case dart::kMapCid:
				of << ",usedOffset=" << AOT_LinkedHashBase_used_data_offset;
				of << ",delOffset=" << AOT_LinkedHashBase_deleted_keys_offset;
				of << ",dataOffset=" << AOT_LinkedHashBase_data_offset;
				break;
			case dart::kClosureCid:
				of << ",fnOffset=" << AOT_Closure_function_offset;
				of << ",contextOffset=" << AOT_Closure_context_offset;
				of << ",epOffset=" << AOT_Closure_entry_point_offset;
				break;

			case dart::kTypedDataUint8ArrayCid:
				of << ",lenOffset=" << typedLen << ",dataOffset=" << typedData << ",elem=1";
				break;
			case dart::kTypedDataInt8ArrayCid:
				of << ",lenOffset=" << typedLen << ",dataOffset=" << typedData << ",elem=1,signed=true";
				break;
			case dart::kTypedDataUint16ArrayCid:
				of << ",lenOffset=" << typedLen << ",dataOffset=" << typedData << ",elem=2";
				break;
			case dart::kTypedDataInt16ArrayCid:
				of << ",lenOffset=" << typedLen << ",dataOffset=" << typedData << ",elem=2,signed=true";
				break;
			case dart::kTypedDataUint32ArrayCid:
				of << ",lenOffset=" << typedLen << ",dataOffset=" << typedData << ",elem=4";
				break;
			case dart::kTypedDataInt32ArrayCid:
				of << ",lenOffset=" << typedLen << ",dataOffset=" << typedData << ",elem=4,signed=true";
				break;
			case dart::kTypedDataUint64ArrayCid:
				of << ",lenOffset=" << typedLen << ",dataOffset=" << typedData << ",elem=8";
				break;
			case dart::kTypedDataInt64ArrayCid:
				of << ",lenOffset=" << typedLen << ",dataOffset=" << typedData << ",elem=8,signed=true";
				break;

			case dart::kInstanceCid:
				of << ",size=" << AOT_Instance_InstanceSize;
				break;
			default:
				break;
			}
		}
		else {
			of << ",sid=" << (dartCls->Parent() ? (int64_t)dartCls->Parent()->Id() : (int64_t)dart::kInstanceCid);
			of << ",size=" << dartCls->Size();
			of << ",argOff=" << dartCls->TypeArgumentOffset();

			const uint64_t fb = dartCls->FieldBitmap();
			of << ",fblo=" << (uint32_t)(fb & 0xffffffffu);
			of << ",fbhi=" << (uint32_t)(fb >> 32);

			of << ",f={";
			bool first = true;
			for (auto fld : dartCls->Fields()) {
				if (!fld || fld->IsStatic())
					continue;
				if (!first)
					of << ",";
				first = false;
				of << "[" << fld->Offset() << "]=";
				writeLuaString(of, fld->Name());
			}
			of << "}";
		}

		of << "}\n";
	}
}

void SplyraWriter::writeSymbols(std::ostream& of)
{
	// "<hex offset>\t<full name>\t<param,param,...>\n"
	// Duplicate entry points (tear-offs / aliases) keep the first name.
	std::unordered_map<uint64_t, bool> seen;

	of << "SYMS=[====[\n";

	for (auto dartLib : app.libs) {
		if (!dartLib || dartLib->isInternal)
			continue;

		for (auto dartCls : dartLib->classes) {
			if (!dartCls)
				continue;

			for (auto dartFn : dartCls->Functions()) {
				if (!dartFn)
					continue;

				const uint64_t addr = dartFn->Address();
				if (addr == 0)
					continue;
				if (seen.find(addr) != seen.end())
					continue;
				seen[addr] = true;

				std::string name = dartLib->url + "::" + dartCls->Name() + "::" + dartFn->Name();
				// closures share the "<anonymous closure>" name, disambiguate by address
				if (dartFn->IsClosure())
					name += std::format("@{:x}", addr);

				of << std::format("{:x}", addr);
				of << '\t';
				of << name;
				of << '\t';
				of << (dartFn->IsStatic() ? '1' : '0');
				of << '\t';
				of << std::format("{:x}", (uint64_t)dartFn->Size());
				of << '\t';
#ifndef NO_CODE_ANALYSIS
				auto& params = dartFn->Params();
				for (size_t i = 0; i < params.size(); i++) {
					if (i != 0)
						of << ',';
					of << params[i].name;
				}
#endif
				of << "\n";
			}
		}
	}

	of << "]====]\n";
}

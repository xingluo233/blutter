--[[
	blutter_splyra.lua
	B(l)utter -> Splyra Hook 脚本（Flutter / Dart AOT / libapp.so）

	使用方法：
	  1. 推送并冷启动目标 App（会把脚本推到设备并 force-stop 后重启）：
	         ./splyra -p <包名> -s blutter_splyra.lua
	     调试期建议加 --no-log，随后用：
	         adb logcat -d -s Splyra | tail -100

	  2. 在文件末尾「用户区」按函数名或偏移安装 Hook。

	要点：
	  * Dart AOT 必须使用 Native.attach（不要用 Native.hook）：钩子会完整保全
	    x15(Dart SP)/x22(Null)/x26(THR)/x27(PP)/x28(HeapBase) 与 q0..q7。
	  * Dart 参数通过栈传递，栈指针在 x15（dart_sp），第 i 个参数在 [x15 + i*8]。
	  * 压缩指针的堆基址在 x28，保存的是 heap_base >> 32，首次 Hook 时自动解出。
]]

local Native = require("Native")
local Log    = require("Log")

-- ===========================================================================
-- [Blutter 数据段]  以下常量与数据表由 B(l)utter 生成，请勿手改
-- ===========================================================================
local ClassIdTagPos, ClassIdTagMask, NumPredefinedCids
local CidObject, CidNull, CidSmi, CidMint, CidDouble, CidBool
local CidString, CidTwoByteString, CidArray, CidImmutableArray, CidGrowableArray
local CidSet, CidMap, CidClosure
local CidUint8Array, CidInt8Array, CidUint16Array, CidInt16Array
local CidUint32Array, CidInt32Array, CidUint64Array, CidInt64Array
local Classes = {}          -- [cid] = { id, name, sid, size, argOff, fblo, fbhi, f, ... }
local SYMS    = ""          -- 紧凑符号表："<hex offset>\t<full name>\t<param,param...>\n"
-- ===========================================================================
-- 数据段结束
-- ===========================================================================

local TAG = "[blutter]"
local MaxDepth = 3          -- 对象递归展开深度
local MaxItems = 32         -- 列表/Map 最多展开多少项
local CWS = 4               -- 压缩指针宽度
local ShowNullField = false

local libapp   = nil        -- libapp.so 基址 (Ptr)
local heapBase = nil        -- Dart 堆基址 (Ptr)
local HookedAt = {}         -- 已安装 hook 的 offset -> HookHandle

local Addr2Sym = {}         -- offset(number) -> { name = string, params = {string} }
local Name2Off = {}         -- full name  -> offset(number)
local SymParsed = false

-- ===========================================================================
-- 基础工具
-- ===========================================================================
local function toI32(v)
	v = v % 4294967296
	if v >= 2147483648 then v = v - 4294967296 end
	return v
end

local function smiOf(tv)
	return math.floor(toI32(tv) / 2)
end

local function isHeapTv(tv)
	return tv % 2 == 1
end

local function quote(s)
	if type(s) ~= "string" then return tostring(s) end
	if #s > 256 then s = s:sub(1, 256) .. "..." end
	s = s:gsub("\\", "\\\\"):gsub("\"", "\\\""):gsub("\n", "\\n"):gsub("\r", "\\r")
	return "\"" .. s .. "\""
end

local function utf8Char(cp)
	if cp < 0x80 then
		return string.char(cp)
	elseif cp < 0x800 then
		return string.char(0xC0 + math.floor(cp / 0x40), 0x80 + cp % 0x40)
	elseif cp < 0x10000 then
		return string.char(0xE0 + math.floor(cp / 0x1000),
			0x80 + math.floor(cp / 0x40) % 0x40, 0x80 + cp % 0x40)
	else
		return string.char(0xF0 + math.floor(cp / 0x40000),
			0x80 + math.floor(cp / 0x1000) % 0x40,
			0x80 + math.floor(cp / 0x40) % 0x40, 0x80 + cp % 0x40)
	end
end

local function utf16leToUtf8(s)
	local out, i, n = {}, 1, #s
	while i + 1 <= n do
		local u = s:byte(i) + s:byte(i + 1) * 0x100
		i = i + 2
		local cp
		if u >= 0xD800 and u <= 0xDBFF and i + 1 <= n then
			local u2 = s:byte(i) + s:byte(i + 1) * 0x100
			if u2 >= 0xDC00 and u2 <= 0xDFFF then
				cp = 0x10000 + (u - 0xD800) * 0x400 + (u2 - 0xDC00)
				i = i + 2
			else
				cp = 0xFFFD
			end
		elseif u >= 0xDC00 and u <= 0xDFFF then
			cp = 0xFFFD
		else
			cp = u
		end
		out[#out + 1] = utf8Char(cp)
	end
	return table.concat(out)
end

-- 首次 Hook 时从 x28 解出 Dart 堆基址
local HeapDiagDone = false

local function ensureHeap(ctx)
	if heapBase then return true end
	local reg = ctx:reg("heap")
	if not reg or reg:isNull() then return false end
	local raw = reg:toInt()
	if not raw or raw == 0 then return false end

	-- Dart AOT 的 x28 保存 heap_base 的高 32 位（低 32 位可能带标记位，
	-- 例如实测到 0x800000072 对应 heap_base = 0x7200000000）。
	-- 解压：heap_base = (x28 & 0xFFFFFFFF) << 32。
	local low = raw % 4294967296
	local cand
	if low ~= 0 then
		cand = low * 4294967296
	elseif raw >= 4294967296 and raw <= 281474976710656 then
		cand = raw
	end

	if not cand or cand < 4294967296 or cand > 281474976710656 then
		if not HeapDiagDone then
			HeapDiagDone = true
			Log.w(TAG, string.format("x28 is not a heap base yet (raw=0x%x), retrying on next hook", raw))
		end
		return false
	end

	heapBase = Native.ptr(cand)
	if not HeapDiagDone then
		HeapDiagDone = true
		Log.i(TAG, string.format("Dart heap base = 0x%x (x28 raw=0x%x)", cand, raw))
	end
	return true
end

local function decompress(tv)
	if not heapBase then return nil end
	return heapBase + toI32(tv)
end

local function cidAt(objPtr)
	local tag = Native.readU32(objPtr)
	if not tag then return nil end
	return math.floor(tag / 2 ^ ClassIdTagPos) % (ClassIdTagMask + 1)
end

local function fieldNameOf(cls, off)
	local f = cls.f
	if f and f[off] and f[off] ~= "" then return f[off] end
	return string.format("off_%x", off)
end

local function isNativeField(cls, off)
	local idx = math.floor(off / CWS)
	local lo, hi = cls.fblo or 0, cls.fbhi or 0
	if idx < 32 then
		return math.floor(lo / 2 ^ idx) % 2 == 1
	elseif idx < 64 then
		return math.floor(hi / 2 ^ (idx - 32)) % 2 == 1
	end
	return false
end

local function nativeValueText(addr)
	local d = Native.readDouble(addr)
	local bs = Native.readBytes(addr, 8)
	if not bs or #bs < 8 then return "?" end
	local b1, b2, b3, b4, b5, b6, b7, b8 = bs:byte(1, 8)
	local lo = b1 + b2 * 0x100 + b3 * 0x10000 + b4 * 0x1000000
	local hi = b5 + b6 * 0x100 + b7 * 0x10000 + b8 * 0x1000000
	if hi == 0 then
		return string.format("%d", lo)
	end
	if hi < 0x200000 then
		return string.format("%d", hi * 4294967296 + lo)
	end
	return string.format("%g", d or 0)
end

-- ===========================================================================
-- Dart 对象解码
-- ===========================================================================
local fmtTagged, fmtObject

local function readDartString(p, cls)
	local raw = Native.readU32(p + cls.lenOffset)
	if not raw then return "<bad string>" end
	local len = math.floor(toI32(raw) / 2)
	if len <= 0 then return "" end
	if len > 4096 then len = 4096 end
	return Native.readBytes(p + cls.dataOffset, len) or "<bad string>"
end

local function readDartTwoByteString(p, cls)
	local raw = Native.readU32(p + cls.lenOffset)
	if not raw then return "<bad string>" end
	local len = math.floor(toI32(raw) / 2)
	if len <= 0 then return "" end
	if len > 2048 then len = 2048 end
	local bs = Native.readBytes(p + cls.dataOffset, len * 2)
	if not bs then return "<bad string>" end
	return utf16leToUtf8(bs)
end

local function fmtList(dataPtr, len, depth, elemSize)
	local n = len
	if n > MaxItems then n = MaxItems end
	local out = {}
	for i = 0, n - 1 do
		out[#out + 1] = (fmtTagged(Native.readU32(dataPtr + i * elemSize), depth - 1))
	end
	local s = table.concat(out, ", ")
	if len > n then s = s .. ", ... (" .. len .. ")" end
	return "[" .. s .. "]"
end

local function fmtTyped(dataPtr, len, elem, isSigned, depth)
	local n = len
	if n > MaxItems then n = MaxItems end
	local out = {}
	for i = 0, n - 1 do
		local addr = dataPtr + i * elem
		local v
		if elem == 1 then
			v = Native.readU8(addr)
			if v and isSigned and v >= 0x80 then v = v - 0x100 end
		elseif elem == 2 then
			v = Native.readU16(addr)
			if v and isSigned and v >= 0x8000 then v = v - 0x10000 end
		elseif elem == 4 then
			v = isSigned and Native.readS32(addr) or Native.readU32(addr)
		else
			v = isSigned and Native.readS64(addr) or Native.readU64(addr)
		end
		out[#out + 1] = tostring(v)
	end
	local s = table.concat(out, ", ")
	if len > n then s = s .. ", ... (" .. len .. ")" end
	return "[" .. s .. "]"
end

local function fmtLinkedHash(p, cls, depth, isMap)
	local ru = Native.readU32(p + cls.usedOffset)
	local used = ru and math.floor(toI32(ru) / 2) or 0
	local ref = Native.readU32(p + cls.dataOffset)
	if not ref or not isHeapTv(ref) then
		return isMap and "{}" or "[]"
	end
	local arrPtr = decompress(ref) - 1
	local arrCls = Classes[CidArray]
	if not arrCls then return isMap and "{}" or "[]" end
	local data = arrPtr + arrCls.dataOffset
	local out = {}
	if isMap then
		local cnt = math.floor(used / 2)
		if cnt > math.floor(MaxItems / 2) then cnt = math.floor(MaxItems / 2) end
		for i = 0, cnt - 1 do
			local k = Native.readU32(data + (i * 2) * CWS)
			local v = Native.readU32(data + (i * 2 + 1) * CWS)
			out[#out + 1] = (fmtTagged(k, depth - 1)) .. ": " .. (fmtTagged(v, depth - 1))
		end
	else
		local cnt = used
		if cnt > MaxItems then cnt = MaxItems end
		for i = 0, cnt - 1 do
			out[#out + 1] = (fmtTagged(Native.readU32(data + i * CWS), depth - 1))
		end
	end
	local s = table.concat(out, ", ")
	if isMap then return "{" .. s .. "}" end
	return "[" .. s .. "]"
end

local function fmtClosure(p, cls)
	local ep = Native.readPtr(p + cls.epOffset)
	if not ep or ep:isNull() or not libapp then return "Closure(?)" end
	local off = ep:toInt() - libapp:toInt()
	local nm = Addr2Sym[off] and Addr2Sym[off].name or string.format("sub_%x", off)
	return "Closure(" .. nm .. ")"
end

local function fmtInstance(p, cls, depth)
	-- 从根类到当前类依次展开各自声明的字段
	local chain = {}
	local c = cls
	while c do
		chain[#chain + 1] = c
		if c.id == CidObject or #chain >= 16 then break end
		c = Classes[c.sid]
	end

	local parts = {}
	for i = #chain, 1, -1 do
		local cc = chain[i]
		local base = 0
		if i < #chain then base = chain[i + 1].size or 0 end
		local off = base
		local sz = cc.size or 0
		while off < sz do
			if cc.argOff and off == cc.argOff then
				off = off + CWS
			elseif isNativeField(cc, off) then
				parts[#parts + 1] = fieldNameOf(cc, off) .. "=" .. nativeValueText(p + off)
				off = off + CWS * 2
			else
				local tv = Native.readU32(p + off)
				if tv == nil then
					off = off + CWS
				else
					local show = true
					if not isHeapTv(tv) and smiOf(tv) == 0 and not ShowNullField then
						show = false
					end
					if show then
						parts[#parts + 1] = fieldNameOf(cc, off) .. "=" .. (fmtTagged(tv, depth - 1))
					end
					off = off + CWS
				end
			end
		end
	end
	return cls.name .. "{" .. table.concat(parts, ", ") .. "}"
end

fmtObject = function(p, cls, depth)
	local cid = cls.id
	if cid == CidNull then return "null" end

	if cid == CidBool then
		local v = Native.readU8(p + cls.valOffset)
		if v == nil then return "?" end
		return v ~= 0 and "true" or "false"
	end
	if cid == CidMint then return tostring(Native.readS64(p + cls.valOffset)) end
	if cid == CidDouble then return tostring(Native.readDouble(p + cls.valOffset)) end
	if cid == CidString then return quote(readDartString(p, cls)) end
	if cid == CidTwoByteString then return quote(readDartTwoByteString(p, cls)) end

	if cid == CidArray or cid == CidImmutableArray then
		local raw = Native.readU32(p + cls.lenOffset)
		local len = raw and math.floor(toI32(raw) / 2) or 0
		return fmtList(p + cls.dataOffset, len, depth, CWS)
	end
	if cid == CidGrowableArray then
		local raw = Native.readU32(p + cls.lenOffset)
		local len = raw and math.floor(toI32(raw) / 2) or 0
		local ref = Native.readU32(p + cls.dataOffset)
		local arrCls = Classes[CidArray]
		if not ref or not isHeapTv(ref) or not arrCls then return "[]" end
		return fmtList(decompress(ref) - 1 + arrCls.dataOffset, len, depth, CWS)
	end
	if cid == CidMap then return fmtLinkedHash(p, cls, depth, true) end
	if cid == CidSet then return fmtLinkedHash(p, cls, depth, false) end
	if cid == CidClosure then return fmtClosure(p, cls) end

	if cls.elem then
		local raw = Native.readU32(p + cls.lenOffset)
		local len = raw and math.floor(toI32(raw) / 2) or 0
		local isSigned = cls.signed == true
		return fmtTyped(p + cls.dataOffset, len, cls.elem, isSigned, depth)
	end

	if cid < NumPredefinedCids then
		return string.format("<predefined %d: %s>", cid, cls.name)
	end
	if depth <= 0 then
		return cls.name .. "{...}"
	end
	return fmtInstance(p, cls, depth)
end

fmtTagged = function(tv, depth)
	if tv == nil then return "?" end
	if not isHeapTv(tv) then
		return tostring(smiOf(tv))
	end
	local tptr = decompress(tv)
	if not tptr then return "?" end
	local p = tptr - 1
	local cid = cidAt(p)
	if not cid then return "?" end
	local cls = Classes[cid]
	if not cls then
		return string.format("<unknown cid %d>@%s", cid, tostring(tptr))
	end
	if depth <= 0 then
		return string.format("%s@%s", cls.name, tostring(tptr))
	end
	return fmtObject(p, cls, depth)
end

-- ===========================================================================
-- 符号表
-- ===========================================================================
-- 混淆包的参数名可能为空（如 ",,"），用 argN 占位以保留参数个数
local function splitParams(s)
	local out, pos, n = {}, 1, 1
	while true do
		local i = s:find(",", pos, true)
		local part = i and s:sub(pos, i - 1) or s:sub(pos)
		if part == "" then part = "arg" .. (n - 1) end
		out[n] = part
		n = n + 1
		if not i then break end
		pos = i + 1
	end
	return out
end

local function parseSyms()
	if SymParsed then return end
	SymParsed = true
	for addr, name, isStatic, size, params in SYMS:gmatch("(%x+)\t([^\t\n]*)\t([01])\t(%x+)\t([^\n]*)\n?") do
		local off = tonumber(addr, 16)
		if off then
			local plist = {}
			if params ~= "" then
				plist = splitParams(params)
			end
			Addr2Sym[off] = { name = name, static = (isStatic == "1"), size = tonumber(size, 16), params = plist }
			if Name2Off[name] == nil then Name2Off[name] = off end
		end
	end
end

local function findSym(pattern)
	parseSyms()
	if Name2Off[pattern] then return Name2Off[pattern], pattern end
	local needle = pattern:gsub("%*", "")
	local bestOff, bestName
	for name, off in pairs(Name2Off) do
		if name:find(needle, 1, true) then
			if not bestOff or off < bestOff then bestOff, bestName = off, name end
		end
	end
	return bestOff, bestName
end

local function symNameOf(off)
	parseSyms()
	local s = Addr2Sym[off]
	return s and s.name or nil
end

local function tableCount(t)
	local n = 0
	for _ in pairs(t) do n = n + 1 end
	return n
end

-- ===========================================================================
-- Hook
-- ===========================================================================
local function fmtArgs(ctx, off, depth)
	local sp = ctx:reg("dart_sp")
	if not sp or sp:isNull() then return "?" end
	local sym = Addr2Sym[off]
	local out = {}
	-- 实例方法的第 0 个位置是 receiver(this)，签名参数从第 1 个开始
	local isStatic = sym and sym.static
	if sym and not isStatic then
		out[#out + 1] = "self=" .. (fmtTagged(Native.readU32(sp), depth))
	end
	local base = (sym and not isStatic) and 1 or 0
	local names = sym and sym.params or nil
	if names and #names > 0 then
		for i = 0, #names - 1 do
			local tv = Native.readU32(sp + (base + i) * 8)
			out[#out + 1] = names[i + 1] .. "=" .. (fmtTagged(tv, depth))
		end
	elseif not sym then
		-- 未知签名：猜测前 3 个
		for i = 0, 2 do
			out[#out + 1] = "arg" .. i .. "=" .. (fmtTagged(Native.readU32(sp + (base + i) * 8), depth))
		end
	end
	return table.concat(out, ", ")
end

local function fmtRetval(retval, depth)
	if not retval then return "?" end
	local ok, v = pcall(function() return retval:toInt() end)
	if not ok or not v then return "?" end
	return fmtTagged(v % 4294967296, depth)
end

local function hook(target, opts)
	opts = opts or {}
	if not libapp then
		Log.e(TAG, "libapp.so 尚未加载，hook 失败（请放在 onLibappHooks 里调用）")
		return nil
	end
	local off, name
	if type(target) == "number" then
		off = target
		name = symNameOf(off)
	else
		off, name = findSym(tostring(target))
		if not off then
			Log.e(TAG, "找不到函数: ", tostring(target))
			return nil
		end
	end
	parseSyms()
	local fnName = opts.name or name or symNameOf(off) or string.format("sub_%x", off)
	local depth = opts.depth or MaxDepth
	local showArgs = opts.args ~= false
	local showRet = opts.ret ~= false
	local info = Addr2Sym[off]
	-- Dart AOT 的函数之间没有对齐填充，inline hook 需要覆盖足够多的完整指令。
	-- 过小的函数（< 16 字节）被 hook 后可能破坏相邻函数，导致 SIGBUS/SIGILL。
	if info and info.size and info.size < 16 then
		Log.w(TAG, string.format("warning: %s is only %d bytes, inline hook may corrupt neighbours", fnName, info.size))
	end

	if HookedAt[off] then
		Log.w(TAG, "already hooked, skip: ", fnName)
		return HookedAt[off]
	end
	local attachOk, handle = pcall(Native.attach, libapp + off, {
		onEnter = function(args, ctx)
			ensureHeap(ctx)
			if opts.onEnter then
				local ok, err = pcall(opts.onEnter, ctx, args, fnName, info)
				if not ok then Log.e(TAG, "onEnter 异常: ", tostring(err)) end
			end
			if showArgs then
				Log.i(TAG, "> ", fnName, "(", fmtArgs(ctx, off, depth), ")")
			end
		end,
		onLeave = function(retval, ctx)
			if opts.onLeave then
				local ok, err = pcall(opts.onLeave, retval, ctx, fnName, info)
				if not ok then Log.e(TAG, "onLeave 异常: ", tostring(err)) end
			end
			if showRet then
				Log.i(TAG, "< ", fnName, " => ", fmtRetval(retval, depth))
			end
		end,
	})
	if not attachOk then
		Log.e(TAG, "attach failed for ", fnName, ": ", tostring(handle))
		return nil
	end
	HookedAt[off] = handle
	return handle
end

local function hookAll(pattern, opts, limit)
	parseSyms()
	opts = opts or {}
	limit = limit or 8 -- Splyra Native.attach 全局最多 64 个槽位
	local needle = pattern:gsub("%*", "")
	local list, skipped = {}, 0
	for name, off in pairs(Name2Off) do
		if name:find(needle, 1, true) then
			-- 过小的函数 inline hook 会破坏相邻代码，批量挂载时直接跳过
			local info = Addr2Sym[off]
			if info and info.size and info.size >= 16 then
				list[#list + 1] = { name = name, off = off }
			else
				skipped = skipped + 1
			end
		end
	end
	if skipped > 0 then
		Log.w(TAG, string.format("hookAll(%s): skipped %d tiny functions (<16 bytes)", pattern, skipped))
	end
	table.sort(list, function(a, b) return a.off < b.off end)
	if #list > limit then
		Log.w(TAG, string.format("hookAll(%s) matches %d functions, only first %d are hooked", pattern, #list, limit))
		while #list > limit do
			table.remove(list)
		end
	end
	local n = 0
	for i = 1, #list do
		local it = list[i]
		if hook(it.off, opts) then n = n + 1 end
	end
	Log.i(TAG, string.format("hookAll(%s): 已挂载 %d 个", pattern, n))
	return n
end

-- ===========================================================================
-- 对外 API（全局 Blutter）
-- ===========================================================================
Blutter = {
	hook      = hook,
	hookAll   = hookAll,
	sym       = symNameOf,
	addr      = findSym,
	names     = function() parseSyms() return Name2Off end,
	addrInfo  = function() parseSyms() return Addr2Sym end,
	classes   = Classes,
	fmt       = fmtTagged,
	obj       = fmtObject,

	arg = function(ctx, i)
		local sp = ctx:reg("dart_sp")
		if not sp or sp:isNull() then return nil end
		return Native.readU32(sp + i * 8)
	end,

	base = function() return libapp end,
	heap = function() return heapBase end,

	str = function(tv)
		if tv == nil or not isHeapTv(tv) then return nil end
		local p = decompress(tv) - 1
		local cid = cidAt(p)
		if cid == CidString then return readDartString(p, Classes[cid]) end
		if cid == CidTwoByteString then return readDartTwoByteString(p, Classes[cid]) end
		return nil
	end,

	int = function(tv)
		if tv == nil then return nil end
		if not isHeapTv(tv) then return smiOf(tv) end
		local p = decompress(tv) - 1
		local cid = cidAt(p)
		if cid == CidMint then return Native.readS64(p + Classes[cid].valOffset) end
		return nil
	end,
}

-- ===========================================================================
-- 入口
-- ===========================================================================
local hooked = false

function onNativeInit()
	Native.onLoad("libapp.so", function(mod)
		if hooked or not mod or not mod.base then return end
		hooked = true
		libapp = mod.base
		parseSyms()
		Log.i(TAG, "libapp.so loaded @ ", tostring(libapp),
			string.format("(%d classes / %d symbols)", tableCount(Classes), tableCount(Name2Off)))
		if onLibappHooks then
			local ok, err = pcall(onLibappHooks)
			if not ok then Log.e(TAG, "onLibappHooks 异常: ", tostring(err)) end
		end
	end)
end

-- ===========================================================================
-- 用户区：在这里写你的 Hook
-- ===========================================================================
-- 提示：先用下面一行把函数名与偏移打到 logcat（会刷屏，找到目标后请注释掉）
--   for name, off in pairs(Blutter.names()) do Log.i("[sym]", string.format("%x", off), name) end
--
-- 按名字 Hook（子串匹配即可，唯一命中时不必写全名）：
--   Blutter.hook("AuthService::verifyVip")
--   Blutter.hook("package:bkash/feature/auth/auth_service.dart::AuthService::verifyVip")
--
-- 自定义处理（args=true 时仍会自动打印参数，ret=false 关闭返回值打印）：
--   Blutter.hook("...::checkSignature", {
--       ret = false,
--       onEnter = function(ctx, args, name, info)
--           Log.i("[sig]", name, "arg0=", Blutter.str(Blutter.arg(ctx, 0)))
--       end,
--   })

function onLibappHooks()
	-- 在这里安装 Hook，例如：
	-- Blutter.hook("AuthService::verifyVip")
end

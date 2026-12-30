# OVERFIT 加载器 —— 功能体不在游戏包里
# 主模组包用固定密钥 AES-256-CBC 加密（pack.txt 的 key 字段标记 fixed），其他人直接打开 pack.bin 看不到源码。
# 设备绑定信息写在 mod\OVERFIT\pack.txt。这里只有公钥，能做四件事：
#   1. 验签名（官方包用 RSA 签名；管理器本机生成的 pack.txt 第二行标记 manager，跳过 RSA 但仍验下面几项）
#   2. 比对 uid（拷别人的包用不了，每台机器的 OS.get_unique_id() 不同）
#   3. 比对有效期 exp（封禁前的备份最多撑到到期）
#   4. 校验密文 SHA-256 后用固定密钥 AES 解密，再把代码挂进树里
# 管理器被删除 → pack 不见了 → 什么都挂不上，菜单不会出现。
# 管理器装着但不运行没关系：只读文件，不要求进程存在。
# 管理器切换「开发版 / 正式版」目录时会把当前目录写进 install.ini 的 mod=（相对游戏根）；
# 加载器按这个目录加载：目录里有 pack.txt+pack.bin 就解包，没有包但有开发版源码 body.gd 就直接加载源码。
extends Node

const MOD_VERSION := "1.0.0"
const LOG_FILE := "user://heihei_loader.log"
const INI_REL := "\\HeiHei\\install.ini"
const UID_REL := "\\UNFIT\\overfit_uid.txt"
# 主模组固定加密密钥（与打包脚本 make-pack.js 保持一致）
const PACK_KEY_HEX := "4d9b04167c113afea8f40302c50ace0a1a28670429e566510eb1f8b61cb3785d"
const PACK_IV_HEX := "0949901516b05059940339faa1a03d15"

# 模组包签名公钥（RSA-2048，SPKI PEM）。私钥只在服务器上。
const MODPACK_PUBKEY := "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAncIp13JwMy8R9b/+PdujSSXtx4B8I0gAMEpedb6lF2R+KzoAgtgJQg1qHxQC+nHgxhQzGwK/Mkb8N+hY4xP3Kv50aqISDqPDlVo/oZxJZg2fyP899S8usdv+yIw/0hOwUwf4Lut/r0Gg6ewdEZYBd/+xpSrz8Zay8rPI3AUthxRnRHBfzf1BL4K8s1ovHffbZi/F590cs3UV8I4o0gIZwVXebKH7PToXBD8IjTPV2ljS8eKre2ZjsvCvl3CfzGeYl7/r9txaZI4zhXLBr0Lsi+fhNgjCMtxO7QV57rynskOScfkkqE8PBANr1Nm51rRz0U4FgCuCIywFTfgXthl0fwIDAQAB\n-----END PUBLIC KEY-----"

var install_dir := ""
var exe_name := ""
# install.ini 的 mod=：管理器当前切换到哪个模组目录（相对游戏根，如 OVERFIT 开发版 / mod\OVERFIT / <none>）
var active_mod_rel := ""
var _notice: CanvasLayer = null
var _mounted := false
# 首次装上 / 升级后这一台机器还没有设备标识，管理器要等 uid 落盘才能取包；
# 为了不让用户手动重开游戏，这里每 2 秒重试一次，最多 3 分钟。
var _retry_at := 0.0
var _retry_left := 0

func _ready() -> void:
	process_mode = Node.PROCESS_MODE_ALWAYS
	_log("loader " + MOD_VERSION + " at " + Time.get_datetime_string_from_system())
	_retry_left = 90
	_boot()

func _process(_delta: float) -> void:
	if _mounted or _retry_left <= 0:
		return
	if float(Time.get_ticks_msec()) / 1000.0 < _retry_at:
		return
	_retry_left -= 1
	_boot()

func _boot() -> void:
	if _mounted:
		return
	var uid := _device_uid()
	_write_uid(uid)
	var err := _locate()
	if not err.is_empty():
		_log("不可用：" + err)
		_retry_later()
		return
	var moddir := _mod_dir()
	if moddir.is_empty():
		_log("不可用：当前切换为未安装模组状态（mod=<none>）")
		_retry_later()
		return
	# 目录里有模组包（正式版目录）→ 走验签 + 固定密钥解密
	if FileAccess.file_exists(moddir + "\\pack.txt") and FileAccess.file_exists(moddir + "\\pack.bin"):
		var pack := _read_pack(moddir)
		if pack.is_empty():
			_log("不可用：模组包读不到（等管理器下发）")
			_retry_later()
			return
		var body := _open_pack(pack, uid)
		if body.is_empty():
			return
		_mount(body)
		return
	# 目录里没有包但有开发版源码（开发版目录）→ 直接加载 body.gd，改完即生效
	var src_path := moddir + "\\body.gd"
	if FileAccess.file_exists(src_path):
		var sf := FileAccess.open(src_path, FileAccess.READ)
		if sf == null:
			_log("不可用：开发版源码打不开 " + src_path)
			_retry_later()
			return
		var src := sf.get_as_text()
		sf.close()
		if src.strip_edges().is_empty():
			_log("不可用：开发版源码是空的 " + src_path)
			_retry_later()
			return
		_log("加载开发版源码 " + src_path + "（" + str(src.length()) + " 字符）")
		_mount(src)
		return
	_log("不可用：目录里没有模组包也没有开发版源码（" + moddir + "）")
	_retry_later()

func _mount(body: String) -> void:
	var script := GDScript.new()
	script.source_code = body
	var code := script.reload()
	if code != OK:
		_log("不可用：body 编译失败 " + str(code))
		return
	var node = script.new()
	if node == null:
		_log("不可用：body 实例化失败")
		return
	add_child(node)
	_mounted = true
	_log("body 已挂载，共 " + str(body.length()) + " 字符")

func _retry_later() -> void:
	_retry_at = float(Time.get_ticks_msec()) / 1000.0 + 2.0

func _device_uid() -> String:
	var id := OS.get_unique_id()
	return id.strip_edges()

# 设备标识写给管理器看：管理器算不出 OS.get_unique_id()，只能由这里落盘再读
func _write_uid(uid: String) -> void:
	if uid.is_empty():
		return
	var appdata := OS.get_environment("APPDATA")
	if appdata.is_empty():
		return
	var dir_path := appdata + "\\UNFIT"
	if not DirAccess.dir_exists_absolute(dir_path):
		DirAccess.make_dir_recursive_absolute(dir_path)
	var f := FileAccess.open(appdata + UID_REL, FileAccess.WRITE)
	if f == null:
		_log("uid 写不进去：" + str(FileAccess.get_open_error()))
		return
	f.store_string(uid)
	f.close()

# 从 %LOCALAPPDATA%\HeiHei\install.ini 找管理器安装目录，再确认主程序还在；
# 如果游戏目录里已经有一套完整的 mod\OVERFIT 模组包，优先直接用游戏目录（安装规则：游戏目录优先，空间不足才回退管理器目录）。
func _has_pack_at(root: String) -> bool:
	if root.is_empty():
		return false
	return DirAccess.dir_exists_absolute(root + "\\mod\\OVERFIT") \
		and FileAccess.file_exists(root + "\\mod\\OVERFIT\\pack.txt") \
		and FileAccess.file_exists(root + "\\mod\\OVERFIT\\pack.bin")

func _locate() -> String:
	var game_root := OS.get_executable_path().get_base_dir()
	# 不管走不走 game_root 捷径，都要先把 install.ini 里的 mod=（当前激活的模组目录）读出来
	var local := OS.get_environment("LOCALAPPDATA")
	if not local.is_empty():
		var f := FileAccess.open(local + INI_REL, FileAccess.READ)
		if f != null:
			while not f.eof_reached():
				var line := f.get_line().strip_edges()
				if line.begins_with("dir="):
					install_dir = line.substr(4).strip_edges()
				elif line.begins_with("exe="):
					exe_name = line.substr(4).strip_edges()
				elif line.begins_with("mod="):
					active_mod_rel = line.substr(4).strip_edges()
			f.close()
	if _has_pack_at(game_root):
		install_dir = game_root
		exe_name = OS.get_executable_path().get_file()
		return ""
	if local.is_empty():
		return "拿不到 LOCALAPPDATA"
	if install_dir.is_empty():
		return "未找到管理器记录"
	if not DirAccess.dir_exists_absolute(install_dir):
		return "管理器目录不存在"
	if not exe_name.is_empty() and not FileAccess.file_exists(install_dir + "\\" + exe_name):
		return "管理器主程序不存在"
	return ""

# 当前激活的模组目录（绝对路径）。mod= 没写时沿用旧位置 install_dir\mod\OVERFIT；
# mod=<none>（管理器切到「未安装模组」）返回空，不加载任何模组。
func _mod_dir() -> String:
	var rel := active_mod_rel
	if rel.is_empty():
		rel = "mod\\OVERFIT"
	if rel == "<none>":
		return ""
	if rel.find(":") > 0 or rel.begins_with("/"):
		return rel
	return install_dir + "\\" + rel

# pack.txt 两行：第一行 payload，第二行 base64 签名；pack.bin 是明文代码（兼容旧版密文）
func _read_pack(moddir: String) -> Dictionary:
	var txt_path := moddir + "\\pack.txt"
	var bin_path := moddir + "\\pack.bin"
	if not FileAccess.file_exists(txt_path):
		return {}
	if not FileAccess.file_exists(bin_path):
		return {}
	var tf := FileAccess.open(txt_path, FileAccess.READ)
	if tf == null:
		return {}
	var lines: Array[String] = []
	while not tf.eof_reached():
		var l := tf.get_line().strip_edges()
		if not l.is_empty():
			lines.append(l)
	tf.close()
	if lines.size() < 2:
		return {}
	var bf := FileAccess.open(bin_path, FileAccess.READ)
	if bf == null:
		return {}
	var enc := bf.get_buffer(bf.get_length())
	bf.close()
	if enc.is_empty():
		return {}
	return {"payload": lines[0], "sig": lines[1], "enc": enc}

func _open_pack(pack: Dictionary, uid: String) -> String:
	var payload: String = pack["payload"]
	var sig_text: String = pack["sig"]
	var enc: PackedByteArray = pack["enc"]
	var manager_pack := sig_text == "manager"
	# 管理器本机生成的 pack.txt 没有 RSA 私钥签名，第二行写 manager；官方包仍走 RSA 验签
	if not manager_pack:
		var sig := Marshalls.base64_to_raw(sig_text)
		if sig.is_empty():
			_log("不可用：签名解不出来")
			return ""
		var key := CryptoKey.new()
		var kerr := key.load_from_string(MODPACK_PUBKEY, true)
		if kerr != OK:
			_log("不可用：公钥加载失败 " + str(kerr))
			return ""
		var digest := _sha256(payload.to_utf8_buffer())
		if not Crypto.new().verify(HashingContext.HASH_SHA256, digest, sig, key):
			_log("不可用：签名校验失败（包被改过或不是官方下发的）")
			_notice_show("模组包校验失败", "请用 HeiHei 管理器重新下载模组")
			return ""

	var parts := payload.split("|", true)
	if parts.size() != 8 or parts[0] != "v2":
		_log("不可用：payload 格式不认识")
		return ""
	var p_uid := parts[1]
	var p_ver := parts[2]
	var p_exp := parts[4].to_int()
	var p_key := parts[5]
	var p_iv := parts[6]
	var p_bhash := parts[7]
	if p_key != "fixed" or not p_iv.is_empty():
		_log("不可用：模组包格式不受支持（仅接受固定密钥加密包）")
		_notice_show("模组包格式过旧", "请在 HeiHei 管理器里重新下载模组")
		return ""

	if uid.is_empty() or p_uid != uid:
		_log("不可用：设备不匹配（本机 " + uid + " / 包 " + p_uid + "）")
		_notice_show("该模组包绑定了别的设备", "请在 HeiHei 管理器里重新下载")
		return ""

	var now_ms := int(Time.get_unix_time_from_system() * 1000.0)
	if now_ms > p_exp:
		_log("不可用：模组包已过期（exp=" + str(p_exp) + " now=" + str(now_ms) + "）")
		_notice_show("模组包已过期", "运行一次 HeiHei 管理器即可自动续期")
		return ""

	if _sha256(enc).hex_encode() != p_bhash:
		_log("不可用：内容完整性不符")
		_notice_show("模组包已损坏", "请用 HeiHei 管理器重新下载模组")
		return ""

	var body := ""
	var plain := _pack_decrypt(enc)
	if plain.is_empty():
		_log("不可用：解密失败或填充不合法")
		_notice_show("模组包已损坏", "请用 HeiHei 管理器重新下载模组")
		return ""
	body = plain.get_string_from_utf8()
	if body.strip_edges().is_empty():
		_log("不可用：解密后内容为空")
		return ""
	var mode_name := "固定密钥"
	if manager_pack:
		mode_name += "/管理器生成"
	_log("包已解开（" + mode_name + "）ver=" + p_ver + " exp=" + str(p_exp) + " 密文=" + str(enc.size()) + "B 明文=" + str(body.length()) + " 字符")
	return body

func _pack_decrypt(enc: PackedByteArray) -> PackedByteArray:
	var aes := AESContext.new()
	var st := aes.start(AESContext.MODE_CBC_DECRYPT, PACK_KEY_HEX.hex_decode(), PACK_IV_HEX.hex_decode())
	if st != OK:
		return PackedByteArray()
	var plain := aes.update(enc)
	aes.finish()
	if plain.size() < 16:
		return PackedByteArray()
	var pad := int(plain[plain.size() - 1])
	if pad < 1 or pad > 16 or pad > plain.size():
		return PackedByteArray()
	return plain.slice(0, plain.size() - pad)

func _sha256(data: PackedByteArray) -> PackedByteArray:
	var ctx := HashingContext.new()
	ctx.start(HashingContext.HASH_SHA256)
	ctx.update(data)
	return ctx.finish()

# 出问题得让人看见原因，否则 F6 毫无反应会被当成 bug
func _notice_show(title: String, detail: String) -> void:
	if _notice != null and is_instance_valid(_notice):
		return
	_notice = CanvasLayer.new()
	_notice.layer = 128
	add_child(_notice)
	var root := Control.new()
	root.anchor_left = 0.0
	root.anchor_top = 0.0
	root.anchor_right = 1.0
	root.anchor_bottom = 0.0
	root.offset_top = 18
	root.offset_bottom = 96
	_notice.add_child(root)
	var bg := ColorRect.new()
	bg.anchor_right = 1.0
	bg.anchor_bottom = 1.0
	bg.color = Color(0.10, 0.10, 0.11, 0.96)
	root.add_child(bg)
	var box := VBoxContainer.new()
	box.anchor_left = 0.0
	box.anchor_top = 0.0
	box.anchor_right = 1.0
	box.anchor_bottom = 1.0
	box.offset_left = 22
	box.offset_right = -22
	box.offset_top = 14
	box.alignment = BoxContainer.ALIGNMENT_CENTER
	root.add_child(box)
	var t := Label.new()
	t.text = "OVERFIT · " + title
	t.add_theme_font_size_override("font_size", 20)
	t.add_theme_color_override("font_color", Color(1.0, 0.78, 0.42))
	box.add_child(t)
	var d := Label.new()
	d.text = detail
	d.add_theme_font_size_override("font_size", 15)
	d.add_theme_color_override("font_color", Color(0.82, 0.82, 0.85))
	box.add_child(d)
	# 常驻不淡出：拷别人的包 / 用过期备份的人每次进游戏都看得见原因，也知道自己没有功能

func _log(text: String) -> void:
	var f := FileAccess.open(LOG_FILE, FileAccess.WRITE)
	if f == null:
		return
	f.store_line("[HeiHei] " + text)
	f.store_line("uid=" + OS.get_unique_id())
	f.store_line("LOCALAPPDATA=" + OS.get_environment("LOCALAPPDATA"))
	f.store_line("install_dir=" + install_dir + " exe=" + exe_name)

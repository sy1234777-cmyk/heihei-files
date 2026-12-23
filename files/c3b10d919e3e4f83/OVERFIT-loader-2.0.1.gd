# OVERFIT 加载器 —— 功能体不在游戏包里
# 真正的菜单代码加密放在管理器安装目录的 mod\pack.bin，密钥与设备绑定信息写在 mod\pack.txt，
# 两者都由服务器用 RSA 私钥签名下发。这里只有公钥，能做四件事：
#   1. 验签名（改包 / 换包 / 手写 pack.txt 一律过不了）
#   2. 比对 uid（拷别人的包用不了，每台机器的 OS.get_unique_id() 不同）
#   3. 比对有效期 exp（封禁前的备份最多撑到到期）
#   4. 校验密文 SHA-256 后 AES-256-CBC 解密，再把代码挂进树里
# 管理器被删除 → pack 不见了 → 什么都挂不上，菜单不会出现。
# 管理器装着但不运行没关系：只读文件，不要求进程存在。
extends Node

const MOD_VERSION := "2.0.1"
const LOG_FILE := "user://heihei_loader.log"
const INI_REL := "\\HeiHei\\install.ini"
const PACK_TXT_REL := "\\mod\\pack.txt"
const PACK_BIN_REL := "\\mod\\pack.bin"
const UID_REL := "\\UNFIT\\overfit_uid.txt"

# 模组包签名公钥（RSA-2048，SPKI PEM）。私钥只在服务器上。
const MODPACK_PUBKEY := "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAncIp13JwMy8R9b/+PdujSSXtx4B8I0gAMEpedb6lF2R+KzoAgtgJQg1qHxQC+nHgxhQzGwK/Mkb8N+hY4xP3Kv50aqISDqPDlVo/oZxJZg2fyP899S8usdv+yIw/0hOwUwf4Lut/r0Gg6ewdEZYBd/+xpSrz8Zay8rPI3AUthxRnRHBfzf1BL4K8s1ovHffbZi/F590cs3UV8I4o0gIZwVXebKH7PToXBD8IjTPV2ljS8eKre2ZjsvCvl3CfzGeYl7/r9txaZI4zhXLBr0Lsi+fhNgjCMtxO7QV57rynskOScfkkqE8PBANr1Nm51rRz0U4FgCuCIywFTfgXthl0fwIDAQAB\n-----END PUBLIC KEY-----"

var install_dir := ""
var exe_name := ""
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
	var pack := _read_pack()
	if pack.is_empty():
		_log("不可用：模组包读不到（等管理器下发）")
		_retry_later()
		return
	var body := _open_pack(pack, uid)
	if body.is_empty():
		return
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

# 从 %LOCALAPPDATA%\HeiHei\install.ini 找管理器安装目录，再确认主程序还在
func _locate() -> String:
	var local := OS.get_environment("LOCALAPPDATA")
	if local.is_empty():
		return "拿不到 LOCALAPPDATA"
	var f := FileAccess.open(local + INI_REL, FileAccess.READ)
	if f == null:
		return "未找到管理器记录"
	while not f.eof_reached():
		var line := f.get_line().strip_edges()
		if line.begins_with("dir="):
			install_dir = line.substr(4).strip_edges()
		elif line.begins_with("exe="):
			exe_name = line.substr(4).strip_edges()
	f.close()
	if install_dir.is_empty():
		return "管理器记录里没有安装路径"
	if not DirAccess.dir_exists_absolute(install_dir):
		return "管理器目录不存在"
	if not exe_name.is_empty() and not FileAccess.file_exists(install_dir + "\\" + exe_name):
		return "管理器主程序不存在"
	return ""

# pack.txt 两行：第一行 payload，第二行 base64 签名；pack.bin 是密文
func _read_pack() -> Dictionary:
	var txt_path := install_dir + PACK_TXT_REL
	var bin_path := install_dir + PACK_BIN_REL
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
	var sig := Marshalls.base64_to_raw(pack["sig"])
	var enc: PackedByteArray = pack["enc"]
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

	var parts := payload.split("|")
	if parts.size() != 8 or parts[0] != "v2":
		_log("不可用：payload 格式不认识")
		return ""
	var p_uid := parts[1]
	var p_ver := parts[2]
	var p_exp := parts[4].to_int()
	var p_key := parts[5]
	var p_iv := parts[6]
	var p_bhash := parts[7]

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
		_log("不可用：密文完整性不符")
		_notice_show("模组包已损坏", "请用 HeiHei 管理器重新下载模组")
		return ""

	var aes := AESContext.new()
	var st := aes.start(AESContext.MODE_CBC_DECRYPT, p_key.hex_decode(), p_iv.hex_decode())
	if st != OK:
		_log("不可用：解密初始化失败 " + str(st))
		return ""
	var plain := aes.update(enc)
	aes.finish()
	if plain.size() < 16:
		_log("不可用：解密结果异常，长度 " + str(plain.size()))
		return ""
	var pad := int(plain[plain.size() - 1])
	if pad < 1 or pad > 16 or pad > plain.size():
		_log("不可用：填充不合法 " + str(pad))
		return ""
	plain = plain.slice(0, plain.size() - pad)
	var body := plain.get_string_from_utf8()
	if body.strip_edges().is_empty():
		_log("不可用：解密后内容为空")
		return ""
	_log("包已解开 ver=" + p_ver + " exp=" + str(p_exp) + " 密文=" + str(enc.size()) + "B 明文=" + str(body.length()) + " 字符")
	return body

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

# 2.0.1 测试副本：验证管理器从服务器取加载器

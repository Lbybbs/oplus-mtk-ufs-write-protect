# 欧加 MTK 设备伪回锁后系统内无法写分区：根因与 LK 补丁方案

> **⚠️ 免责声明（务必先读）**
>
> 本文档仅供**学习、研究与个人设备维护**参考。修改 bootloader（LK）属于**高风险操作**，可能导致设备**永久变砖**、无法开机、丢失全部数据、失去保修。请务必先完整备份、确认理解每一步、并具备 EDL/BROM 救砖能力。
>
> **作者不对任何因使用本文档造成的设备损坏、数据丢失、经济损失或法律问题承担责任。下载、刷写或参考本文档即表示你已知悉并自行承担全部风险。**
>
> 修改 bootloader 亦可能违反厂商服务条款及部分地区法律法规，请自行评估合规性。请仅在**你本人拥有**的设备上操作。

## 适用范围

- **仅在一台设备上实测通过**：OPPO / OnePlus 系 MTK 机型，SoC **mt6993**，设备代号 `OP64D7L1`，Android 17 / SDK 37，内核 6.12 GKI。
- **其他机型与固件版本不保证适用。** LK 布局、函数偏移、甚至写保护实现都可能不同。本文给出的偏移只对上述版本有效，移植方法见文末。

## 问题现象

设备处于"伪回锁"状态（锁标志被伪造为 locked，但 bootloader 实际已解锁）时，系统内 root（KernelSU）无法写入 boot 类分区：

```sh
dd if=some.img of=/dev/block/by-name/vendor_boot_b bs=1M
# dd: /dev/block/by-name/vendor_boot_b: write error: Remote I/O error
```

可排除的常见原因：

| 嫌疑 | 排除依据 |
| --- | --- |
| SELinux | 无任何 `avc: denied`，错误码是 `EIO` 而非 `EACCES` |
| 内核 block 层只读 | `/sys/block/sdc/sdcXX/ro` 为 `0` |
| DAC 权限 | 节点 `brw------- root:root`，root 可打开，读 300MB/s 正常 |
| dd 程序问题 | root 下 `dd` 读完全正常 |
| 文件系统只读 | 直写块设备，与挂载无关 |

## 根因：UFS 固件级写保护

内核日志给出决定性证据：

```
sd 0:0:0:2: [sdc] Sense Key : 0x7 [current]     ← DATA PROTECT
sd 0:0:0:2: [sdc] ASC=0x27 ASCQ=0x1             ← WRITE PROTECTED
sd 0:0:0:2: [sdc] CDB: opcode=0x2a ...          ← WRITE(10)
critical target error, dev sdc, sector 5285888 op 0x1:(WRITE)
```

`sector 5285888` 正是 `vendor_boot_b` 的起始扇区，`sector 5154816` 正是 `boot_b` 的起始扇区。

**保护范围**（实测）：

| 分区 | 槽位 | 写入 |
| --- | --- | --- |
| `vendor_boot_a` / `boot_a` / `lk_a` | 非当前 | ✅ 可写 |
| `vendor_boot_b` / `boot_b` / `lk_b` | **当前** | ❌ EIO |
| `misc` | 共享 | ✅ 可写 |

**写入方**：MTK LK 在拉起 Android 前，调用 `sec_write_protect_flow()` 对当前 Boot LU 下发 UFS 写保护命令。fastboot 与 recovery 环境不经过该流程，因此可以正常刷写。

## 定位方法

### 1. 提取 LK

```sh
adb shell su -c "dd if=/dev/block/by-name/lk_b of=/sdcard/lk_b.img"
adb pull /sdcard/lk_b.img
```

### 2. 找字符串

```sh
strings -a -t x lk_b.img | grep -iE "write.?protect|bypass|Part_WP"
```

关键命中：

```
12975e [SEC] Bypass Write Protect!
10f2f8 set_write_protect
130fdf sec_write_protect_flow
11011c [Part_WP]Input name is NULL
```

### 3. 注意 MTK 头偏移

LK 文件偏移 0 处是 MTK header（magic `0x58881688`，name `lk`），**代码实际从 `0x200` 开始**。计算 ADRP 引用时必须减去这个偏移，否则一条都匹配不上。

### 4. ADRP+ADD 扫描定位引用代码

见 `tools/locate_wp.py`。核心是解析 ARM64 的 `ADRP`+`ADD` 指令对，用 `(pc - hdr) & ~0xFFF + (imm << 12) + imm12 + hdr` 还原字符串地址。

### 5. 反汇编出闸门

`sec_write_protect_flow` 位于 `0x0be694`：

```
0x0be6a8: cmp  w1, #2          ; 参数2 == 2 ?
0x0be6ac: b.eq 0x0be6c4        ;   → bypass
0x0be6b0: and  w8, w0, #0xff
0x0be6b4: cmp  w8, #4          ; 参数1低字节 == 4 ?
0x0be6b8: b.eq 0x0be6c4        ;   → bypass
0x0be6bc: cmp  w8, #1
0x0be6c0: b.ne 0x0be6e8        ; ← 唯一闸门：不满足则设写保护
0x0be6c4: "[SEC] Bypass Write Protect!"   ; bypass 出口，返回 0
```

**关键结论**：该函数全 LK 只有 1 个调用者（`0x015850`），其内部调用的分区保护函数 `0x042824` 有 5 个调用点，**全部在本函数体内**，且 `0x042824` 无其他外部调用者。也就是说设置写保护的通路只有这一条。

## 补丁

把唯一闸门 `b.ne` 改成 `nop`：

| 文件偏移 | 原字节 | 新字节 | 含义 |
| --- | --- | --- | --- |
| `0x0be6c0` | `41 01 00 54` | `1f 20 03 d5` | `b.ne` → `nop` |

修改后任何参数都会 fall through 到 `0x0be6c4` 的 bypass 出口，不再设置任何分区写保护。

本机实测：`lk_a` 与 `lk_b` 内容完全相同，两侧都需打补丁。

## 刷入

**注意**：LK 自身也在保护范围内，无法在系统内写入，必须通过 fastboot / recovery / EDL 刷入。

```sh
adb reboot bootloader
fastboot flash lk_b lk_b_patched.img
fastboot reboot
```

更稳妥的做法（可回退）：

1. 只刷非当前槽的 LK（如 `lk_a`）
2. `fastboot --set-active=a` 切槽重启
3. 验证当前槽可写；若异常，`fastboot --set-active=b` 切回

## 验证

```sh
# 零净变化写入：读 4KB 再原样写回
dd if=/dev/block/by-name/vendor_boot_b of=/tmp/a.bin bs=4096 count=1
dd if=/tmp/a.bin of=/dev/block/by-name/vendor_boot_b bs=4096 count=1 oflag=direct
sync
dmesg | grep -i "critical target error"   # 应无输出
```

更严格的做法是改一个字节后读回，确认内容真的变化，再写回原值并校验整分区 SHA-256。

## 风险

1. **LK 是 bootloader，写错即变砖**，救砖需要 BROM/EDL 与对应 DA。
2. 补丁绕过的是**整条分区写保护流程**，`boot` / `vendor_boot` / `system` / `vbmeta` 等会一并失去该层保护——这正是目的，但安全等级是下降的。
3. 本补丁**不影响锁状态伪造逻辑**（伪回锁由另一段代码实现），只关闭写保护。
4. 系统 OTA 可能覆盖 LK，升级后需重新打补丁。

## 移植到其他机型

偏移、甚至寄存器分配都可能不同，但方法可复用：

1. 提 LK，确认 MTK 头大小（常见 `0x100` / `0x200`，可试 `0` / `0x40` / `0x80` / `0x100` / `0x180` / `0x200` / `0x400` / `0x800` / `0x1000`，用脚本统计命中数）
2. `strings` 找 `[SEC] Bypass Write Protect!` 或 `sec_write_protect_flow`
3. 用 `tools/locate_wp.py` 定位引用点
4. 反汇编找判断分支，确认修改后能落到 bypass 出口
5. **先用非当前槽验证**，确认可回退再全量

## 参考

- AOSP / MTK LK 中 `platform/<soc>/write_protect.c` 的 `set_write_protect()` 与 `bypass_wp` 逻辑
- ARM64 `ADRP` / `ADD(immediate)` 编码（ARM ARM）
- UFS 写保护：Sense Key `0x7` / ASC `0x27`（WRITE PROTECTED）

## 许可

文档采用 CC BY-NC-SA 4.0；脚本采用 MIT。

# 技术分析：UFS 写保护与 LK 补丁

本文记录一次完整的根因定位过程，供移植参考。所有偏移量仅对应测试机型（mt6993 / `OP64D7L1` / Android 17 / 内核 6.12）。

## 1. 现象与排除

系统内 root 写入当前槽 boot 类分区：

```
dd: /dev/block/by-name/vendor_boot_b: write error: Remote I/O error
```

逐层排除：

### 1.1 不是 dd

```sh
$ dd if=/dev/block/by-name/vendor_boot_a of=/dev/null bs=1M count=8
8388608 bytes copied, 0.025 s, 320 MB/s      # 读完全正常
```

### 1.2 不是 DAC 权限

```
brw------- 1 root root u:object_r:boot_block_device:s0 259, 26 /dev/block/sdc42
```

root 可打开（`count=0` 返回 0），读正常。

### 1.3 不是 SELinux

- `getenforce` → `Enforcing`
- `dmesg` 中无任何 `avc: denied`
- 错误码是 `EIO` 而不是 `EACCES`
- su 域 `u:r:ksu:s0`，`CapEff` 全开，`Seccomp=0`

### 1.4 不是内核 block 层只读

```sh
$ cat /sys/block/sdc/ro          # 0
$ cat /sys/block/sdc/sdc80/ro    # 0
$ cat /sys/block/sdc/sdc42/ro    # 0
```

若内核以 `BLKROSET` 标记只读，此处必为 `1`。**这是关键反证**。

## 2. 真正的错误来源

```sh
$ dmesg | grep -A3 "Sense Key : 0x7"
sd 0:0:0:2: [sdc] tag#16 Sense Key : 0x7 [current]
sd 0:0:0:2: [sdc] tag#16 ASC=0x27 ASCQ=0x1
sd 0:0:0:2: [sdc] tag#16 CDB: opcode=0x2a  2a 00 00 0a 15 00 00 00 01 00
critical target error, dev sdc, sector 5285888 op 0x1:(WRITE)
```

解读：

| 字段 | 含义 |
| --- | --- |
| `Sense Key 0x7` | DATA PROTECT |
| `ASC=0x27 ASCQ=0x1` | WRITE PROTECTED |
| `opcode=0x2a` | WRITE(10) |
| `sector 5285888` | `vendor_boot_b` 起始扇区 |

对照组：

| 分区 | 起始扇区 | 结果 |
| --- | --- | --- |
| `vendor_boot_a` | 3483648 | 成功 |
| `vendor_boot_b` | **5285888** | EIO，日志指向该扇区 |
| `boot_a` | 3352576 | 成功 |
| `boot_b` | **5154816** | EIO，日志指向该扇区 |
| `misc` | 64 | 成功 |

结论：**写保护来自 UFS 控制器本身，且只作用于当前启动槽的 boot 类分区。**

## 3. 在 LK 中定位

### 3.1 提取

```sh
adb shell su -c "dd if=/dev/block/by-name/lk_b of=/sdcard/lk_b.img"
```

注意分区名是 `lk_a` / `lk_b`（`bootloader1` 指向的 `lk1` 是悬空链接）。

### 3.2 MTK header

```
00000000: 8816 8858 4826 1c00 6c6b 0000 0000 0000
```

- magic `0x58881688`
- size `0x001c2648`
- name `lk`
- **实际载荷从 `0x200` 开始**

计算字符串引用时若忽略这个偏移，`ADRP+ADD` 一条也匹配不上。可用已知字符串（如 `[SEC] Bypass Write Protect!`）反推：对 `hdr ∈ {0, 0x40, 0x80, 0x100, 0x180, 0x200, 0x400, 0x800, 0x1000}` 逐一试算，命中数最高者即正确值（本例 `0x200` 命中 18 处）。

### 3.3 关键字符串

| 偏移 | 字符串 |
| --- | --- |
| `0x12975e` | `[SEC] Bypass Write Protect!` |
| `0x12fb0f` | `%s:%d: write protect result = %d` |
| `0x10f2f8` | `set_write_protect` |
| `0x130fdf` | `sec_write_protect_flow` |
| `0x11011c` | `[Part_WP]Input name is NULL` |
| `0x110139` | `[Part_WP] bio set fialed` |

与 MTK 源码中 `platform/<soc>/write_protect.c` 的 `if (!bypass_wp) set_write_protect(); else "Bypass write protect!"` 结构一致。

### 3.4 引用点

| 代码偏移 | 指向 |
| --- | --- |
| `0x0be6c4` | `[SEC] Bypass Write Protect!` |
| `0x0be74c` 等 9 处 | `set_write_protect` |
| `0x0be674` | `sec_write_protect_flow` |

即 `sec_write_protect_flow` 位于 `0x0be694` 起。

## 4. 反汇编

```
0x0be6a8: cmp  w1, #2
0x0be6ac: b.eq 0x0be6c4        ; bypass
0x0be6b0: and  w8, w0, #0xff
0x0be6b4: cmp  w8, #4
0x0be6b8: b.eq 0x0be6c4        ; bypass
0x0be6bc: cmp  w8, #1
0x0be6c0: b.ne 0x0be6e8        ; ← 唯一闸门
0x0be6c4: adrp x0, #0x129000
0x0be6c8: add  x0, x0, #0x55e  ; "[SEC] Bypass Write Protect!"
0x0be6cc: bl   0x99480         ; pal_log_err
0x0be6d0: mov  w0, wzr         ; return 0
...
0x0be6e8: ...                  ; 实际写保护流程
```

调用方：

```
0x015844: bl   0x781d4        ; 取状态值
0x015848: mov  w1, w0         ; 参数2 = 状态
0x01584c: mov  w0, wzr        ; 参数1 = 0
0x015850: bl   0xbe694        ; sec_write_protect_flow(0, state)
```

由于参数1恒为 0，`w8 = 0`，前两个 `b.eq` 不成立，**是否设保护完全由 `0x0be6c0` 的 `b.ne` 决定**。

### 4.1 调用关系验证

- `sec_write_protect_flow` 的调用者：**仅 1 个**（`0x015850`）
- 其内部调用的 `0x042824`：5 个调用点，**全部位于本函数体内**
- `0x042824` 的外部调用者：**0 个**

因此关闭这一个分支即可覆盖全部写保护路径，无需逐分区处理。

## 5. 补丁

| 文件偏移 | 原 | 新 |
| --- | --- | --- |
| `0x0be6c0` | `41 01 00 54`（`b.ne`） | `1f 20 03 d5`（`nop`） |

修改后：

```
0x0be6bc: cmp  w8, #1
0x0be6c0: nop
0x0be6c4: "[SEC] Bypass Write Protect!"   ; 无条件进入 bypass
```

## 6. 刷入限制

补丁加载前，LK 自身也受保护：

| 分区 | 系统内可写 |
| --- | --- |
| `lk_a`（非当前槽） | ✅ |
| `lk_b`（当前槽） | ❌ EIO |

所以必须通过 fastboot / recovery / EDL 刷入一次，之后系统内即可自由写入。

## 7. 验证方法

严格验证（改一字节后读回，再恢复）：

```sh
F=/data/local/tmp/dv.bin
dd if=/dev/block/by-name/vendor_boot_b of=$F bs=4096 count=1
# 修改 $F 末字节后写回
dd if=$F of=/dev/block/by-name/vendor_boot_b bs=4096 count=1 oflag=direct
sync; echo 3 > /proc/sys/vm/drop_caches
dd if=/dev/block/by-name/vendor_boot_b bs=4096 count=1 iflag=direct | md5sum   # 应变化
```

> ⚠️ **务必用独立的临时文件保存原始内容**。测试中曾因复用跨步骤的临时文件，把另一分区（`misc`）的数据写入 `vendor_boot_b` 首块，导致分区损坏；最终靠完整备份镜像恢复。备份与独立临时文件名是硬性要求。

## 8. 小结

| 层 | 结论 |
| --- | --- |
| 应用层 | 无关 |
| SELinux | 无关（无 avc，EIO 而非 EACCES） |
| Linux block | 无关（`ro=0`） |
| UFS 固件 | **写保护来源**（Sense Key 0x7 / ASC 0x27） |
| LK | **下发写保护者**（`sec_write_protect_flow`） |

补丁点只有一个 32 位指令，但定位它需要处理 MTK header 偏移、ADRP 页相对寻址、以及调用关系验证。

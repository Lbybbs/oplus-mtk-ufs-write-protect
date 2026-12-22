# 欧加 MTK 伪回锁「分区写保护」破局：从硬件级 I/O 报错到 4 字节 LK 补丁

> **🚨 醒目免责声明（玩火前必读）**
>
> 修改 Bootloader (LK) 属于**极高危操作**！一个字节填错，你的爱机就会变成一块精美的**半导体砖头**。
> - 请确保你手里有对应机型的 **BROM / EDL 救砖手段与可用 DA**。
> - 动工前请务必**全盘备份**。
> - 本项目仅供底层逆向、内核研究与个人设备折腾参考，作者不为任何炸机、丢数据、失去保修或法律后果背锅。玩机有风险，下手需谨慎！

---

## 🎯 遇上了什么鬼？

给欧加（OPPO / OnePlus）天玑机型折腾了「伪回锁」（欺骗系统处于 Locked 状态，但底层其实解锁了）后，明明手里握着 KernelSU 的最高 root 权限，想直接 `dd` 刷个 boot 分区却当场翻车：

```sh
# 满心欢喜以为能直刷...
dd if=some.img of=/dev/block/by-name/vendor_boot_b bs=1M
# 结果当头一棒：
# dd: /dev/block/by-name/vendor_boot_b: write error: Remote I/O error
```

### 排除一圈常规嫌疑

| 嫌疑 | 排除依据 |
| :--- | :--- |
| SELinux 拦截 | 翻遍日志一条 `avc: denied` 都没有，报的是 `EIO`（输入输出错误），不是 `EACCES`（权限拒绝） |
| Block 层被置只读 | `/sys/block/sdc/sdcXX/ro` 明晃晃写着 `0` |
| 文件节点权限 | `brw------- root:root`，root 读取跑到 300MB/s，唯独写不进去 |
| 文件系统只读 | 直接写块设备，跟挂载状态无关 |

---

## 🔬 真相大白：UFS 固件级写保护

最后在内核 `dmesg` 里抓到了现行：

```text
sd 0:0:0:2: [sdc] Sense Key : 0x7 [current]     ← 💥 DATA PROTECT
sd 0:0:0:2: [sdc] ASC=0x27 ASCQ=0x1             ← 🔒 WRITE PROTECTED
sd 0:0:0:2: [sdc] CDB: opcode=0x2a ...          ← SCSI WRITE(10) 指令被拒
critical target error, dev sdc, sector 5285888 op 0x1:(WRITE)
```

`sector 5285888` 正是 `vendor_boot_b` 的起始扇区，`sector 5154816` 正是 `boot_b` 的起始扇区。

**幕后黑手：** MTK 的 Little Kernel (LK) 在引导进入 Android 之前，偷偷执行了 `sec_write_protect_flow()`，直接给当前活跃槽位（Boot LU）下发了 **UFS 硬件级写保护**。Fastboot 和 Recovery 模式不走这段流程，所以不受影响。

| 分区状态 | 写入表现 |
| :--- | :--- |
| **当前槽位**（`boot_b` / `vendor_boot_b` / `lk_b`） | ❌ **EIO 报错（被硬件写保护锁死）** |
| **非当前槽位**（`boot_a` / `vendor_boot_a` / `lk_a`） | ✅ 正常可写 |
| **共享分区**（`misc` 等） | ✅ 正常可写 |

---

## 🛠️ 拆弹过程：手撕 LK 逆向定位

### 1. 提取 LK 镜像

```sh
adb shell su -c "dd if=/dev/block/by-name/lk_b of=/sdcard/lk_b.img"
adb pull /sdcard/lk_b.img
```

### 2. 顺藤摸瓜找字符串

```sh
strings -a -t x lk_b.img | grep -iE "write.?protect|bypass|Part_WP"
```

关键命中：

```
12975e  [SEC] Bypass Write Protect!
10f2f8  set_write_protect
130fdf  sec_write_protect_flow
11011c  [Part_WP]Input name is NULL
```

> 💡 **踩坑注意（MTK Header 偏移）**
> LK 文件偏移 0 处是 MTK header（magic `0x58881688`，name `lk`），**代码实际从 `0x200` 开始**。计算 ADRP 引用时必须减掉这个偏移，否则一条都匹配不上。这个偏移在不同机型上可能是 `0x100` / `0x180` / `0x400` 等，用脚本统计命中数试出来。

### 3. ADRP+ADD 扫描定位引用代码

见 `tools/locate_wp.py`。核心是解析 ARM64 的 `ADRP` + `ADD` 指令对，用 `(pc - hdr) & ~0xFFF + (imm << 12) + imm12 + hdr` 还原字符串地址。

### 4. 破译控制闸门

`sec_write_protect_flow` 位于 `0x0be694`：

```asm
0x0be6a8: cmp  w1, #2          ; 检查参数 2 是否为 2
0x0be6ac: b.eq 0x0be6c4        ; 是 -> 直接跳往 Bypass
0x0be6b0: and  w8, w0, #0xff
0x0be6b4: cmp  w8, #4          ; 检查参数 1 低字节是否为 4
0x0be6b8: b.eq 0x0be6c4        ; 是 -> 直接跳往 Bypass
0x0be6bc: cmp  w8, #1
0x0be6c0: b.ne 0x0be6e8        ; 👈 【核心闸门】：不满足条件就无情落入设锁逻辑
0x0be6c4: "[SEC] Bypass Write Protect!"   ; Bypass 成功出口，返回 0
```

**关键结论**：该函数在全 LK 里只有 1 个调用者（`0x015850`），它内部调用的分区保护函数 `0x042824` 有 5 个调用点，**全部在本函数体内**，且 `0x042824` 没有其他外部调用者。也就是说，设置写保护的通路只有这一条，堵住它就行。

---

## 💉 一针见血：4 字节 NOP 补丁

既然只有 `0x0be6c0` 的 `b.ne` 在刁难我们，直接把它**无害化成 NOP**：

| 文件偏移 | 原始机器码 | 补丁机器码 | 修改效果 |
| :--- | :--- | :--- | :--- |
| `0x0be6c0` | `41 01 00 54`（`b.ne`） | `1f 20 03 d5`（`nop`） | **无条件滑入 Bypass 分支**，全部分区写保护彻底失效 |

改完之后任何参数都会 fall through 到 `0x0be6c4` 的 bypass 出口，不再设置任何分区写保护。

> 📌 本机实测：`lk_a` 与 `lk_b` 内容完全相同，两侧都需打补丁。

---

## 🚀 刷入与验证指南

### 1. 刷写 LK

LK 自身也在保护范围内，无法在系统内写入，必须通过 fastboot / recovery / EDL 刷入：

```sh
adb reboot bootloader
fastboot flash lk_b lk_b_patched.img
fastboot reboot
```

> 🛡️ **优雅测试法（可回退，防翻车必看）**
> 1. 先刷到**非当前槽**（当前是 B 就刷 `lk_a`）
> 2. `fastboot --set-active=a` 切槽启动
> 3. 进系统验证顺利后再刷另一个槽；若异常，`fastboot --set-active=b` 切回，原地满血复活

### 2. 验证写入

```sh
# 读 4KB 出来，再直接写回去（零净变动验证）
dd if=/dev/block/by-name/vendor_boot_b of=/tmp/test.bin bs=4096 count=1
dd if=/tmp/test.bin of=/dev/block/by-name/vendor_boot_b bs=4096 count=1 oflag=direct
sync

# 检查内核日志：若空空如也，恭喜解除封印
dmesg | grep -i "critical target error"
```

更严格的做法是改一个字节后读回，确认内容真的变化，再写回原值并校验整分区 SHA-256。

---

## ⚠️ 风险清单

1. **LK 是 bootloader，写错即变砖**，救砖需要 BROM/EDL 与对应 DA。
2. 补丁绕过的是**整条分区写保护流程**，`boot` / `vendor_boot` / `system` / `vbmeta` 等会一并失去该层保护，这正是目的，但安全等级是下降的。
3. 本补丁**不影响锁状态伪造逻辑**（伪回锁由另一段代码实现），只关闭写保护。
4. 系统 OTA 可能覆盖 LK，升级后需重新打补丁。

---

## 🧩 移植到其它 MTK 机型

偏移、甚至寄存器分配都可能不同，但方法完全通用：

1. 提取 LK，确认 MTK 头大小（常见 `0x100` / `0x200`，可试 `0` / `0x40` / `0x80` / `0x100` / `0x180` / `0x200` / `0x400` / `0x800` / `0x1000`，用脚本统计命中数）
2. `strings` 找 `[SEC] Bypass Write Protect!` 或 `sec_write_protect_flow`
3. 用 `tools/locate_wp.py` 定位引用点
4. 反汇编找判断分支，确认修改后能落到 bypass 出口
5. **先用非当前槽验证**，确认可回退再全量

---

## 📚 参考

- AOSP / MTK LK 中 `platform/<soc>/write_protect.c` 的 `set_write_protect()` 与 `bypass_wp` 逻辑
- ARM64 `ADRP` / `ADD(immediate)` 编码（ARM ARM）
- UFS 写保护：Sense Key `0x7` / ASC `0x27`（WRITE PROTECTED）

---

## 📜 协议

- 文档：[CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/)
- 脚本工具：[MIT License](LICENSE)

# MTK LK UFS 分区写保护补丁

本项目记录如何绕过部分 OPPO / OnePlus 天玑设备的 LK 分区写保护，并提供 LK 地址定位脚本。

补丁适用于测试机型：`mt6993`、`OP64D7L1`、Android 17、内核 6.12。其他机型需要自行确认偏移和指令，补丁不保证兼容。

## 风险

LK 补丁属于高危操作。

- 写入错误的 LK 镜像可能导致设备无法启动。
- 修改前需要备份完整分区。
- 刷机前需要准备对应机型的 BROM / EDL 工具、可用 DA 和救砖方法。
- 补丁绕过当前槽位的 boot 类分区写保护，安全性会降低。
- 系统升级可能覆盖 LK，升级后可能需要重新打补丁。

本项目仅供逆向、内核研究和个人设备测试使用。作者不承担设备损坏、数据丢失或保修失效等责任。

## 问题现象

在伪回锁状态下，系统内可以使用 root 权限读取分区，写入当前槽位分区会返回 `Remote I/O error`：

```sh
dd if=some.img of=/dev/block/by-name/vendor_boot_b bs=1M
```

内核日志会显示 UFS 写保护：

```text
Sense Key : 0x7 [current]
ASC=0x27 ASCQ=0x1
CDB: opcode=0x2a
critical target error, dev sdc, sector 5285888 op 0x1:(WRITE)
```

对应含义：

| 字段 | 含义 |
| --- | --- |
| Sense Key `0x7` | DATA PROTECT |
| ASC `0x27`、ASCQ `0x1` | WRITE PROTECTED |
| opcode `0x2a` | WRITE(10) |
| sector `5285888` | `vendor_boot_b` 起始扇区 |

常见分区写入结果：

| 分区 | 写入结果 |
| --- | --- |
| 当前槽位 `boot_b`、`vendor_boot_b`、`lk_b` | `EIO` |
| 非当前槽位 `boot_a`、`vendor_boot_a`、`lk_a` | 正常 |
| `misc` 等共享分区 | 正常 |

## 根因

LK 启动时执行 `sec_write_protect_flow()`，该函数向 UFS 控制器设置 Boot LU 写保护。系统内快照、SELinux、文件节点权限和 Linux block 层只读标记均正常。

测试机型的关键分支位于 LK 偏移 `0x0be6c0`：

```asm
0x0be6bc: cmp  w8, #1
0x0be6c0: b.ne 0x0be6e8
0x0be6c4: "[SEC] Bypass Write Protect!"
```

将 `b.ne` 替换为 `NOP` 后，参数检查无法进入写保护流程，控制流直接到达 bypass 分支：

| LK 文件偏移 | 原始机器码 | 补丁机器码 |
| --- | --- | --- |
| `0x0be6c0` | `41 01 00 54`，`b.ne` | `1f 20 03 d5`，`nop` |

测试机型中 `lk_a` 和 `lk_b` 内容相同，两侧都需要打补丁。

## 定位 LK 偏移

提取 LK：

```sh
adb shell su -c "dd if=/dev/block/by-name/lk_b of=/sdcard/lk_b.img"
adb pull /sdcard/lk_b.img
```

运行定位脚本：

```sh
python3 tools/locate_wp.py lk_b.img
```

脚本会：

1. 尝试常见 MTK header 偏移：`0x0` 到 `0x1000`。
2. 扫描 ARM64 `ADRP + ADD` 指令对。
3. 还原字符串文件偏移。
4. 输出写保护相关字符串及引用地址。
5. 安装 Capstone 后输出引用附近的反汇编。

脚本依赖：

```sh
pip install capstone
```

MTK header 不一定固定为 `0x200`。脚本中的候选偏移与反汇编地址需要根据实际镜像核对。

## 移植步骤

1. 提取当前槽位的 LK 镜像。
2. 搜索 `[SEC] Bypass Write Protect!` 或 `sec_write_protect_flow`。
3. 使用 `tools/locate_wp.py` 定位字符串引用。
4. 反汇编确认 bypass 分支和写保护分支。
5. 找到跳转到写保护流程的分支。
6. 验证替换指令后控制流能够进入 bypass 分支。
7. 修改镜像并保存校验值。

补丁偏移、寄存器分配和指令结构可能因机型变化而不同，不能直接套用测试机型的地址。

## 刷入 LK

LK 当前槽位无法在系统内直接写入，需要通过 fastboot、recovery 或 EDL。

```sh
adb reboot bootloader
fastboot flash lk_b lk_b_patched.img
fastboot reboot
```

安全刷入顺序：

1. 将补丁刷入非当前槽位。
2. 使用 `fastboot --set-active=a` 或 `fastboot --set-active=b` 切换槽位。
3. 进入系统并验证写入。
4. 确认正常后再更新另一个槽位。
5. 验证失败时切回原槽位。

本机型需要检查 `lk_a` 和 `lk_b`：

```sh
fastboot --set-active=a
fastboot --set-active=b
```

## 验证写入

读取分区首块并写回：

```sh
dd if=/dev/block/by-name/vendor_boot_b of=/tmp/vendor_boot.bak bs=4096 count=1
dd if=/tmp/vendor_boot.bak of=/dev/block/by-name/vendor_boot_b bs=4096 count=1 oflag=direct
sync
```

检查内核日志：

```sh
dmesg | grep -i "critical target error"
```

严格验证需要修改一个字节并读回，确认数据发生变化。测试完成后恢复原始字节，并保存独立备份。

测试临时文件不能复用来保存分区不同位置的数据，避免覆盖待测分区。

## 技术分析

详细定位过程位于 [`docs/analysis.md`](docs/analysis.md)：

- UFS 错误日志定位
- MTK header 偏移计算
- `ADRP + ADD` 字符串引用还原
- LK 调用关系确认
- 补丁反汇编
- 刷入限制
- 严格验证方法

## 许可

- 文档：[CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/)
- 脚本：[MIT License](LICENSE)

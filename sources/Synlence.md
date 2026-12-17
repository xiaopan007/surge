# SynlenceRule 同类补充

从 [SynlenceLab/SynlenceRule 的 Surge 目录](https://github.com/SynlenceLab/SynlenceRule/tree/main/Rules/Surge)（GPL-3.0）读取普通版 `分类/分类.list`。原始来源和维护周期保留。相同规则以第一次出现为准，允许精确主机、后缀、关键词和不同网段同时存在。上游提供 TOTAL 时对补充文件校验条数，下载不完整则终止该次生成。

| 生成器 | 来源 |
|---|---|
| generate_ai_surge_rules.py | AI，见 [AI 维护说明](AI.md) |
| generate_service_surge_rules.py | Apple、Google、Microsoft、Telegram、Direct、Download、Mail、WeChat，以及并入 Lan 的 Lan 和 LocalLan |
| generate_global_surge_rules.py | Global，保留原有基础规则计算后再追加上游差集 |
| generate_tailscale_surge_rules.py | Tailscale，保留官方 DERP 动态列表 |

保留 PayPal 与 YouTube 的原有生成方式。本次核对时，现有关键词已经覆盖上游额外列出的地区域名和通配符。未新增策略组。

## 分流优先级

- direct、Lan、Download、Mail、WeChat 的基础规则放在 [local](local) 中，修改这些文件可长期保留自定义条目。不要直接改仓库根目录对应的生成结果。
- 新增 Direct、Lan 规则与已分组的主机冲突时保留原分组，包括苹果地区检测。Microsoft 继续尊重 GitHub 的既有分流。冲突判断基于域名、后缀、关键词与相同规则，不模拟所有正则、进程和 IP 匹配。
- Lan 的主机长度正则使用等价写法，避免 Surge 将量词内的逗号解析为字段分隔符。
- 各文件分别去重。跨文件重叠时以 Surge 配置顺序为准。第三方模块可能先于主配置命中。

在仓库根目录运行 `python3 -m unittest discover -s scripts -p 'test_*.py'` 做离线检查。

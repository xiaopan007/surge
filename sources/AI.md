# AI 分流维护

GitHub Actions 每天运行 Update AI Surge Rules，按以下顺序合并规则。

1. [OnePiece Studio / merry](https://github.com/onepiece-studio/merry/blob/main/Surge/AI.list)
2. 本仓库脚本中的 EXTRA_RULES 和 HOST_PATTERNS
3. [SynlenceLab / SynlenceRule](https://github.com/SynlenceLab/SynlenceRule/blob/main/Rules/Surge/AI/AI.list)（GPL-3.0）
4. [SukkaLab / ruleset.skk.moe](https://github.com/SukkaLab/ruleset.skk.moe/blob/master/List/ip/ai.conf)（AGPL-3.0，含 ChatGPT 语音网段）

保留全部上游规则类型。忽略注释、空行，统一规则类型与域名大小写，IP 网段和 ASN 沿用 no-resolve。相同规则保留第一次出现的位置。精确域名、后缀、关键词、正则、进程与彼此包含的不同网段分别保留。新规则随上游自动加入，无需维护名单。下载失败、空文件或行结构异常时终止生成。

手动执行以下命令可更新本地列表、跑合并测试，并让 Global 按原有规则顺序去掉已覆盖条目。

```sh
python3 scripts/generate_ai_surge_rules.py
python3 scripts/test_ai_rules.py
python3 scripts/generate_global_surge_rules.py
```

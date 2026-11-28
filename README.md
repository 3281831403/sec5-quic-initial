sec5-quic-initial
=================

QUIC 前置网关在解析 Initial 包时出现了一组与版本和连接 ID 有关的异常：版本协商包被当成普通 Initial 继续解析，保留位非零的包仍然进入握手，连接 ID 长度超出上限的包被静默接受，令牌没有和源地址绑定就可以复用，批量校验时后一个包继承了前一个包的策略，明显小于 1200 字节的 Initial 被放行，客户端明明支持更高版本却被降级而没有告警，未知版本不报错直接放行，过期令牌仍然有效，失败信息里还带出了连接的 DCID。契约要求：长首部第一字节的最高两位必须是 1，版本字段为大端四字节；版本为 0 表示版本协商包，其后是若干四字节版本号，不得当作 Initial 校验。Initial 包按“令牌长度 varint、令牌、载荷长度 varint、载荷”解析，varint 前缀 00/01/10/11 分别对应 1/2/4/8 字节。校验时版本必须出现在策略 `supported_versions` 中，否则返回 `quicinit-version`；首部保留位必须为零，否则返回 `quicinit-reserved`；DCID 长度必须落在 `min_dcid_len`（缺省 8）与 `max_cid_len`（缺省 20）之间，SCID 长度不得超过 `max_cid_len`，否则分别返回 `quicinit-dcid-length` 与 `quicinit-scid-length`；整个包的字节长度不得小于 `min_initial_size`（缺省 1200），否则返回 `quicinit-size`；需要令牌时缺失返回 `quicinit-token-missing`；令牌文本形如 `地址|到期秒`，地址必须与策略 `addr` 完全一致，否则返回 `quicinit-token-address`；到期秒小于等于策略 `now` 时返回 `quicinit-token-expired`；非 Initial 包返回 `quicinit-not-initial`，畸形输入返回 `quicinit-malformed`。版本协商从服务器偏好列表中挑选第一个客户端也提供的非零版本，客户端与服务器没有共同版本时返回 `quicinit-no-common-version`，版本 0 永远不是可协商结果；选中版本低于客户端提供的最高版本时必须在结果中标记降级。错误列表只允许上述固定错误码，禁止附带连接 ID、令牌或地址内容；批量校验逐项独立，后一项不得继承前一项的策略或令牌状态。不变量：同一字节串多次解析结果相同；解析不修改输入；版本协商与客户端版本书写顺序无关（只按服务器偏好取交集）；空版本列表不产生可协商版本。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |
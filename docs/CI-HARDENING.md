# 🚨 CI 病根治规范（2026-12-04 主人令「CI 一直都这样，找技能彻底解决」）

## 病历（12-04 zenodo-fetch 三轮实战确诊）

| 病 | 实例 | 根因 |
|---|---|---|
| 假绿 | run success 但零产物 | `\|\| true`/`\|\| echo` 兜底吞错 |
| 静默失败 | curl 下载零文件 | 目标目录未 mkdir 就写 |
| 第三方 action 黑盒 | EndBug/add-and-commit 失败无法 debug | 权限/参数不透明 |
| 通知误导 | 手机推送报旧失败 | 第 N 轮成功≠第 1 轮成功，判读以 API run id 为准 |

## 铁律（任何 workflow 出膛前自查，缺一不发）

1. **`set -euo pipefail` 开头**——禁一切 `\|\| true` 吞错；确需容错的步必须 `explicit: exit 1` 分支+打印原因
2. **产物断言步**：job 末尾必须 `test -n "$(ls -A <artifact_dir>)"` 不通过即 FAIL——不许「跑了」当「成了」
3. **先 mkdir 后写**：任何 `curl -o path/` 前必须 `mkdir -p path`
4. **curl 一律 `-f`**（fail on HTTP error），下载后 `test -s` 非空断言
5. **弃第三方 commit action**，用原生 git config+commit+push（permissions: contents: write）
6. **判读只认 API**：`/actions/runs` 的 run id+conclusion，不看通知推送；假绿=sucess 但产物断言无，比 failure 更毒
7. **失败必读日志再改**：禁盲改重跑（盲改=烧配额+病根保留）

## 已验证模板

- `tools/templates/zenodo-fetch.yml`——API 代理下载（runner IP 干净时绕出口 WAF）：set -euo pipefail+mkdir+curl -f+产物断言+原生 commit，r3 实战验证

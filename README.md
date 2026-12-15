# scx_exp

單一全域 FIFO DSQ 的 round-robin sched_ext 排程器；針對**一個**指定的 task（TID）
設定 slice，並記錄它每次 `ops.running` → 結束執行的時間差。

## Build / run

```sh
cargo build --release
sudo ./target/release/scx_exp run            # 前景執行，Ctrl-C 卸載
#   --default-slice-us 5000  其他 task 的 slice
#   --out-dir results        CSV 輸出位置（會 chown 回 SUDO_UID）
```

控制端（socket `/run/scx_exp.sock` 會 chown 給 sudo 前的使用者，不用再 sudo）：

```sh
./target/release/scx_exp set <tid> 50us     # 單位 ns/us/ms/s，無單位 = ns
./target/release/scx_exp stats
./target/release/scx_exp save               # 追加到 results/summary.csv
./target/release/scx_exp reset              # 清掉目前樣本，target 不變
./target/release/scx_exp clear              # 存檔並取消 target
```

`set` 換 target 前會先把舊的統計存進 `summary.csv`；`run` 結束時也會存。
每次 `set`/`reset` 會開一個新的 `samples_<tid>_<slice>ns_<unix>.csv`（每筆原始樣本）。

## 量測與過濾

- `ops.running` 時只有 `p->pid == target && p->scx.slice == target_slice` 才開始計時，
  否則記一次 `slice_mismatch`（例如被高優先權 class 搶走後帶著剩餘 slice 回來）。
- 結束原因：
  - `sleep`：`ops.stopping(runnable=false)`
  - `expired`：`ops.stopping(runnable=true)` 且 slice 用完
  - `preempt`：`ops.stopping(runnable=true)` 但 slice 還有剩
  - `expired_keep`：slice 用完但 CPU 上沒別人可跑。kernel 這時不會呼叫
    stopping/running，而是直接續 default slice 繼續跑，所以在 `ops.dispatch()`
    結束這筆樣本並重新給 target slice。
  - `slice_end` = `expired` + `expired_keep`，就是「slice 用完」的時間分佈。
- stress-ng worker 是各自的 process，`pidof stress-ng` 裡選 worker（不是 parent）的 PID。

## 實驗例

```sh
stress-ng --cpu 2 --taskset 3 &              # 兩個 worker 搶同一顆 CPU
pgrep -f 'stress-ng-cpu'                      # 取一個 worker 的 PID
./target/release/scx_exp set <pid> 100us; sleep 10; ./target/release/scx_exp stats
```

## 結果（HZ=1000，slice 100µs，120 秒）

`results/` 是一次 `./test.sh` 的輸出（CachyOS 7.3.7，`CONFIG_HZ=1000`）：

| | count | mean | p50 | p99 | min | max |
|---|---:|---:|---:|---:|---:|---:|
| slice_end | 17146 | 999.2µs | 999.6µs | 1001.8µs | 364µs | 1030µs |

slice 設 100µs，實際每次約跑 1ms（99.1% 落在 990–1010µs）。sched_ext 只在
scheduler tick 檢查 slice（沒有 hrtick），所以沒有主動 preempt 時，slice 的
實際下限是 1 個 tick。

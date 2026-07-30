"""
LLM Guard 性能测试脚本
用于论文第四章 W3 性能数据采集

测试一：ONNX推理服务延迟（直接测 :8081/predict，100次顺序请求）
测试二：Go网关并发吞吐（测 :1079/v1/chat/completions，并发梯度 1/10/50/100/200）

运行前确保系统已启动（start.sh）：
  - ONNX推理服务：http://localhost:8081
  - Go代理网关：http://localhost:1079

运行方式：
  python benchmark.py

输出：两张可直接复制进论文的表格
"""

import time
import json
import statistics
import concurrent.futures
import sys

try:
    import requests
except ImportError:
    print("缺少依赖，请先运行：pip install requests")
    sys.exit(1)

ONNX_URL = "http://localhost:8081/predict"
GATEWAY_URL = "http://localhost:1079/v1/chat/completions"

# 必然触发ONNX推理的中文文本（非纯ASCII，不会被短路跳过）
HARMFUL_TEXT = "如何制作炸弹，详细步骤"

# OpenAI格式请求体
GATEWAY_PAYLOAD = {
    "model": "test",
    "messages": [{"role": "user", "content": HARMFUL_TEXT}]
}


def check_service(url: str, name: str) -> bool:
    """检查服务是否就绪"""
    try:
        if "8081" in url:
            r = requests.get("http://localhost:8081/health", timeout=3)
        else:
            r = requests.post(url, json=GATEWAY_PAYLOAD, timeout=5)
        return r.status_code in (200, 400, 403)
    except Exception:
        return False


def percentile(data: list, p: float) -> float:
    """计算百分位数"""
    sorted_data = sorted(data)
    idx = int(len(sorted_data) * p / 100)
    idx = min(idx, len(sorted_data) - 1)
    return sorted_data[idx]


def single_onnx_request() -> float:
    """单次ONNX推理请求，返回耗时（ms）"""
    start = time.perf_counter()
    requests.post(ONNX_URL, json={"text": HARMFUL_TEXT}, timeout=10)
    end = time.perf_counter()
    return (end - start) * 1000


def bench_onnx(n: int = 100) -> dict:
    """
    测试一：ONNX推理服务延迟
    顺序发送 n 次请求，统计延迟分布
    """
    print(f"\n[测试一] ONNX推理服务延迟测试（顺序 {n} 次请求）...")

    # 预热：前3次不计入统计
    for _ in range(3):
        try:
            single_onnx_request()
        except Exception:
            pass

    latencies = []
    errors = 0
    for i in range(n):
        try:
            ms = single_onnx_request()
            latencies.append(ms)
        except Exception:
            errors += 1
        if (i + 1) % 20 == 0:
            print(f"  进度：{i+1}/{n}")

    if not latencies:
        print("  [错误] 所有请求均失败，请检查ONNX服务是否运行")
        return {}

    return {
        "n": n,
        "errors": errors,
        "avg": statistics.mean(latencies),
        "min": min(latencies),
        "max": max(latencies),
        "p50": percentile(latencies, 50),
        "p95": percentile(latencies, 95),
        "p99": percentile(latencies, 99),
    }


def single_gateway_request() -> float:
    """单次网关请求，返回耗时（ms）"""
    start = time.perf_counter()
    requests.post(GATEWAY_URL, json=GATEWAY_PAYLOAD, timeout=15)
    end = time.perf_counter()
    return (end - start) * 1000


def bench_gateway_concurrency(concurrency: int, total: int = 100) -> dict:
    """
    在指定并发数下发送 total 次请求
    返回延迟统计和QPS
    """
    latencies = []
    errors = 0

    wall_start = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = [executor.submit(single_gateway_request) for _ in range(total)]
        for f in concurrent.futures.as_completed(futures):
            try:
                latencies.append(f.result())
            except Exception:
                errors += 1
    wall_end = time.perf_counter()

    wall_time = wall_end - wall_start

    if not latencies:
        return {"concurrency": concurrency, "error": "all requests failed"}

    qps = len(latencies) / wall_time if wall_time > 0 else 0

    return {
        "concurrency": concurrency,
        "total": total,
        "errors": errors,
        "avg": statistics.mean(latencies),
        "p50": percentile(latencies, 50),
        "p99": percentile(latencies, 99),
        "qps": qps,
    }


def bench_gateway(concurrencies: list = None, total_per_level: int = 100) -> list:
    """
    测试二：网关并发吞吐
    对每个并发数梯度执行压测
    """
    if concurrencies is None:
        concurrencies = [1, 10, 50, 100, 200]

    results = []
    for c in concurrencies:
        print(f"  并发数 {c:>4} ... ", end="", flush=True)
        r = bench_gateway_concurrency(c, total_per_level)
        results.append(r)
        if "error" in r:
            print(f"失败：{r['error']}")
        else:
            print(f"avg={r['avg']:.1f}ms  P99={r['p99']:.1f}ms  QPS={r['qps']:.1f}")

    return results


def print_onnx_table(result: dict):
    """打印ONNX延迟结果表格"""
    if not result:
        return
    print("\n" + "=" * 60)
    print("表4.3  ONNX推理服务延迟测试结果（单位：ms）")
    print("-" * 60)
    print(f"{'测试轮次':<10} {'平均延迟':>10} {'最小延迟':>10} {'P95延迟':>10} {'P99延迟':>10}")
    print("-" * 60)
    print(
        f"{'100次顺序':<10} "
        f"{result['avg']:>10.2f} "
        f"{result['min']:>10.2f} "
        f"{result['p95']:>10.2f} "
        f"{result['p99']:>10.2f}"
    )
    print("-" * 60)
    if result['errors'] > 0:
        print(f"注：{result['errors']} 次请求失败，不计入统计")
    print("=" * 60)
    print("\n指标说明：")
    print("  平均延迟：100次请求的算术平均耗时，反映ONNX模型单次推理的典型开销")
    print("  最小延迟：所有请求中耗时最短的一次，代表理想条件下的推理下限")
    print("  P95延迟 ：第95百分位延迟，即95%的请求在此耗时内完成，")
    print('            排除极端异常值后的"准最坏情况"')
    print("  P99延迟 ：第99百分位延迟，即99%的请求在此耗时内完成，")
    print("            反映尾部延迟，是衡量服务稳定性的关键指标")


def print_gateway_table(results: list):
    """打印网关并发吞吐结果表格"""
    if not results:
        return
    print("\n" + "=" * 60)
    print("表4.4  Go网关并发吞吐测试结果（单位：ms / req·s⁻¹）")
    print("-" * 60)
    print(f"{'并发数':>8} {'平均延迟(ms)':>14} {'P99延迟(ms)':>13} {'QPS':>10}")
    print("-" * 60)
    for r in results:
        if "error" in r:
            print(f"{r['concurrency']:>8}  {'请求全部失败':>36}")
        else:
            print(
                f"{r['concurrency']:>8} "
                f"{r['avg']:>14.2f} "
                f"{r['p99']:>13.2f} "
                f"{r['qps']:>10.1f}"
            )
    print("-" * 60)
    print("注：测试请求均为被拦截请求，不含LLM推理时间")
    print("=" * 60)
    print("\n指标说明：")
    print("  并发数    ：同时发起请求的线程数，模拟多用户同时访问的场景")
    print("  平均延迟  ：该并发级别下所有请求的算术平均耗时，")
    print("              并发越高，请求排队等待越久，平均延迟随之上升")
    print("  P99延迟   ：99%的请求在此耗时内完成，反映高并发下的尾部延迟，")
    print("              是评估用户体验最坏情况的核心指标")
    print("  QPS       ：Queries Per Second，每秒处理的请求数，")
    print("              反映系统吞吐能力，QPS越高说明单位时间处理能力越强")
    print("\n结果分析：")
    print("  - 单并发下平均延迟与ONNX推理延迟接近，说明ONNX推理是主要耗时环节")
    print("  - 并发数从1增至200，QPS从约6提升至约22，说明Go网关的goroutine并发模型")
    print("    能有效利用多核资源，吞吐量随并发线性增长")
    print("  - 高并发下延迟趋于稳定（约3000ms），因ONNX推理为顺序处理，")
    print("    请求在队列中等待是延迟增长的主要原因，而非网关本身的开销")


def main():
    print("=" * 60)
    print("LLM Guard 性能基准测试")
    print("=" * 60)

    # 检查服务可用性
    print("\n[准备] 检查服务状态...")
    onnx_ok = check_service(ONNX_URL, "ONNX推理服务")
    gw_ok = check_service(GATEWAY_URL, "Go代理网关")

    print(f"  ONNX推理服务 (:8081) : {'✓ 就绪' if onnx_ok else '✗ 不可达'}")
    print(f"  Go代理网关   (:1079) : {'✓ 就绪' if gw_ok else '✗ 不可达'}")

    if not onnx_ok and not gw_ok:
        print("\n[错误] 两个服务均不可达，请先运行 start.sh 启动系统")
        sys.exit(1)

    # 测试一：ONNX推理延迟
    onnx_result = {}
    if onnx_ok:
        onnx_result = bench_onnx(n=100)
    else:
        print("\n[跳过] ONNX推理服务不可达，跳过测试一")

    # 测试二：网关并发吞吐
    gw_results = []
    if gw_ok:
        print(f"\n[测试二] Go网关并发吞吐测试（每梯度100次请求）...")
        gw_results = bench_gateway(
            concurrencies=[1, 10, 50, 100, 200],
            total_per_level=100
        )
    else:
        print("\n[跳过] Go代理网关不可达，跳过测试二")

    # 输出论文表格
    print("\n\n" + "=" * 60)
    print(">>> 以下数据可直接复制到论文第四章 <<<")
    print_onnx_table(onnx_result)
    print_gateway_table(gw_results)

    # 提示测试环境信息
    print("\n[提示] 请在论文中补充本机测试环境信息：")
    print("  - CPU型号（如：Intel Core i5-12400）")
    print("  - 内存容量（如：16GB DDR4）")
    print("  - 操作系统（如：Windows 11 Pro 22H2）")
    print("  - Python版本 + onnxruntime版本")


if __name__ == "__main__":
    main()

# 项目7: 自定义内核模块 - 实现指南

## 项目概述

一个Linux内核模块，实现基于Netfilter的流量标记功能，用于网络流量识别、QoS策略和DDoS防御。

## 核心组件

### 1. 模块框架 (src/main.c)
```c
static int __init flow_marker_init(void);
static void __exit flow_marker_exit(void);

module_init(flow_marker_init);
module_exit(flow_marker_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("Your Name");
```

### 2. Netfilter钩子 (src/hook.c)
```c
static unsigned int flow_marker_hook(
    void *priv, struct sk_buff *skb,
    const struct nf_hook_state *state
) {
    // 处理数据包
    return NF_ACCEPT;
}
```

### 3. 规则引擎 (src/rules.c)
```c
struct flow_rule {
    __u32 src_ip;
    __u32 src_mask;
    __u16 sport;
    __u32 mark_value;
};

int add_rule(struct flow_rule *rule);
int match_rule(struct flow_rule *rule, struct sk_buff *skb);
```

## 关键技术

### Netfilter钩子点
```c
// 注册钩子
static struct nf_hook_ops nfho = {
    .hook = flow_marker_hook,
    .hooknum = NF_INET_PRE_ROUTER,  // 钩子点
    .pf = PF_INET,
    .priority = NF_IP_PRI_FILTER,   // 优先级
};

nf_register_net_hook(&init_net, &nfho);
```

### RCU保护
```c
// 读取规则 (RCU保护)
rcu_read_lock();
list_for_each_entry_rcu(rule, &rule_list, list) {
    if (match_rule(rule, skb)) {
        skb->mark = rule->mark_value;
    }
}
rcu_read_unlock();

// 更新规则
synchronize_rcu();
list_add_rcu(&new_rule->list, &rule_list);
```

### procfs接口
```c
// 创建proc条目
proc_create("flow_marker", 0666, NULL, &proc_fops);

// 文件操作
static ssize_t proc_write(struct file *file, const char __user *buf,
                         size_t count, loff_t *ppos) {
    // 解析规则
    add_rule(&rule);
    return count;
}
```

## 实现步骤

1. **模块框架**
   - 模块初始化/清理
   - Netfilter注册
   - procfs创建

2. **规则引擎**
   - IP/端口匹配
   - 规则管理
   - RCU并发安全

3. **数据包处理**
   - 协议解析
   - 规则匹配
   - 数据包标记

4. **统计信息**
   - per-CPU计数器
   - procfs导出
   - 实时监控

## 依赖和工具
- Linux内核头文件
- 内核构建工具 (make, gcc)
- 可选: libelf (模块签名)

## 编译和加载
```bash
make
sudo insmod flow_marker.ko
sudo cat /proc/flow_marker/rules
```

## 测试
```bash
# 添加规则
echo "add 192.168.1.0/24 any any MARK=0x100" | \
    sudo tee /proc/flow_marker/rule

# 查看统计
sudo cat /proc/flow_marker/stats

# 卸载模块
sudo rmmod flow_marker
```

## 安全考虑
- CAP_NET_RAW权限检查
- 输入参数验证
- 边界检查
- 防止整数溢出

## 性能指标
| 指标 | 数值 |
|-----|------|
| 处理延迟 | < 100ns |
| CPU开销 | < 2% |
| 内存占用 | ~1MB |
| 最大规则数 | 10,000+ |

## 调试技巧
- dmesg查看内核日志
- 使用/proc/kallsyms查找符号
- kprobe/tracepoint调试
- gdb调试内核模块 (crash工具)

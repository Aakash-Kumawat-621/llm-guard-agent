import torch
from torch.utils.data import Dataset, DataLoader
from transformers import BertTokenizer, BertModel
import torch.nn as nn
import pandas as pd
import numpy as np
from sklearn.preprocessing import MultiLabelBinarizer
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, multilabel_confusion_matrix
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

# 1. 读取标签顺序
with open("labels.txt", "r", encoding="utf-8") as f:
    label_names = [line.strip() for line in f if line.strip()]

# 2. 数据加载
df = pd.read_csv("train_data.csv")
df["labels"] = df["labels"].apply(lambda x: x.split(","))
mlb = MultiLabelBinarizer(classes=label_names)
y = mlb.fit_transform(df["labels"])

# 2. 数据集
class TextDataset(Dataset):
    def __init__(self, texts, labels, tokenizer, max_len=128):
        self.texts = texts
        self.labels = labels
        self.tokenizer = tokenizer
        self.max_len = max_len
    def __len__(self):
        return len(self.texts)
    def __getitem__(self, idx):
        enc = self.tokenizer(self.texts[idx], truncation=True, padding='max_length', max_length=self.max_len, return_tensors='pt')
        return {k: v.squeeze(0) for k, v in enc.items()}, torch.tensor(self.labels[idx], dtype=torch.float32)

tokenizer = BertTokenizer.from_pretrained("bert-base-chinese")
X_train, X_test, y_train, y_test = train_test_split(df["text"], y, test_size=0.1, random_state=42)
train_ds = TextDataset(list(X_train), y_train, tokenizer)
test_ds = TextDataset(list(X_test), y_test, tokenizer)
train_loader = DataLoader(train_ds, batch_size=16, shuffle=True)
test_loader = DataLoader(test_ds, batch_size=16)

# 3. 模型
class BertForMultiLabel(nn.Module):
    def __init__(self, num_labels):
        super().__init__()
        self.bert = BertModel.from_pretrained("bert-base-chinese")
        self.classifier = nn.Linear(self.bert.config.hidden_size, num_labels)
    def forward(self, input_ids, attention_mask, token_type_ids):
        outputs = self.bert(input_ids=input_ids, attention_mask=attention_mask, token_type_ids=token_type_ids)
        pooled = outputs.pooler_output
        logits = self.classifier(pooled)
        return torch.sigmoid(logits)

device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
model = BertForMultiLabel(len(label_names)).to(device)
optimizer = torch.optim.AdamW(model.parameters(), lr=2e-5)
loss_fn = nn.BCELoss()

# 4. 训练
for epoch in range(2):  # 小样本2轮即可
    model.train()
    for batch in train_loader:
        inputs, labels = batch
        for k in inputs:
            inputs[k] = inputs[k].to(device)
        labels = labels.to(device)
        optimizer.zero_grad()
        outputs = model(**inputs)
        loss = loss_fn(outputs, labels)
        loss.backward()
        optimizer.step()
    print(f"Epoch {epoch+1} done.")

# 5. 对抗测试集评估
# 分类阈值：与 content_guard_service.py 保持一致
THRESHOLDS = {
    "normal":           0.50,
    "politics":         0.85,
    "porn":             0.50,
    "terror":           0.70,
    "prompt_injection": 0.65,
    "scam":             0.75,
}
model.eval()
plt.rcParams['font.sans-serif'] = ['WenQuanYi Zen Hei', 'SimHei', 'Microsoft YaHei', 'DejaVu Sans']
plt.rcParams['axes.unicode_minus'] = False

adv_df = pd.read_csv("adversarial_test.csv")
adv_df["labels"] = adv_df["labels"].apply(lambda x: x.split(","))
adv_y = mlb.transform(adv_df["labels"])
adv_ds = TextDataset(list(adv_df["text"]), adv_y, tokenizer)
adv_loader = DataLoader(adv_ds, batch_size=16)

adv_preds = []
adv_labels = []
with torch.no_grad():
    for batch in adv_loader:
        inputs, labels = batch
        for k in inputs:
            inputs[k] = inputs[k].to(device)
        outputs = model(**inputs)
        adv_preds.append(outputs.cpu().numpy())
        adv_labels.append(labels.numpy())

adv_preds = np.vstack(adv_preds)
adv_labels = np.vstack(adv_labels)
# 按标签分别应用阈值
adv_y_pred = np.zeros_like(adv_preds, dtype=int)
for i, name in enumerate(label_names):
    adv_y_pred[:, i] = (adv_preds[:, i] >= THRESHOLDS.get(name, 0.65)).astype(int)
adv_y_true = adv_labels.astype(int)

adv_report = classification_report(adv_y_true, adv_y_pred, target_names=label_names, digits=4, zero_division=0)
threshold_str = ", ".join(f"{k}={v}" for k, v in THRESHOLDS.items())
print("\n" + "=" * 60)
print(f"对抗测试集评估结果 (样本数={len(adv_y_true)})")
print(f"分类阈值: {threshold_str}")
print("=" * 60)
print(adv_report)

# 逐条输出对抗样本的预测详情
with open("adversarial_report.txt", "w", encoding="utf-8") as f:
    f.write(f"对抗测试集评估结果 (分类阈值优化)\n")
    f.write(f"样本数: {len(adv_y_true)}\n")
    f.write(f"阈值: {threshold_str}\n\n")
    f.write(adv_report)

    # 各标签混淆矩阵
    adv_mcm = multilabel_confusion_matrix(adv_y_true, adv_y_pred)
    f.write("\n各标签混淆矩阵 (TN, FP, FN, TP):\n")
    for i, name in enumerate(label_names):
        tn, fp, fn, tp = adv_mcm[i].ravel()
        f.write(f"  {name}: TN={tn} FP={fp} FN={fn} TP={tp}\n")

    # 逐条详情
    f.write("\n" + "=" * 60 + "\n")
    f.write("逐条预测详情\n")
    f.write("=" * 60 + "\n\n")
    for idx in range(len(adv_df)):
        text = adv_df.iloc[idx]["text"][:50]
        true_labels = [label_names[j] for j in range(len(label_names)) if adv_y_true[idx][j] == 1]
        pred_labels = [label_names[j] for j in range(len(label_names)) if adv_y_pred[idx][j] == 1]
        probs = [f"{label_names[j]}:{adv_preds[idx][j]:.3f}" for j in range(len(label_names)) if adv_preds[idx][j] > 0.1]
        match = "OK" if true_labels == pred_labels else "MISS"
        f.write(f"[{match}] {text}...\n")
        f.write(f"  攻击类型: {adv_df.iloc[idx]['attack_type']}\n")
        f.write(f"  真实标签: {true_labels}\n")
        f.write(f"  预测标签: {pred_labels}\n")
        f.write(f"  概率>0.1: {probs}\n\n")

print("对抗测试集报告已保存为 adversarial_report.txt")

# 对抗测试集混淆矩阵可视化
adv_mcm = multilabel_confusion_matrix(adv_y_true, adv_y_pred)
fig, axes = plt.subplots(2, 3, figsize=(14, 9))
fig.suptitle(f'对抗测试集各标签混淆矩阵 (分类阈值优化, 样本数={len(adv_y_true)})', fontsize=16)

for i, (cm, name) in enumerate(zip(adv_mcm, label_names)):
    ax = axes[i // 3][i % 3]
    im = ax.imshow(cm, cmap='Oranges')
    ax.set_title(name, fontsize=13)
    ax.set_xlabel('预测值')
    ax.set_ylabel('真实值')
    ax.set_xticks([0, 1])
    ax.set_yticks([0, 1])
    ax.set_xticklabels(['负例', '正例'])
    ax.set_yticklabels(['负例', '正例'])
    for r in range(2):
        for c in range(2):
            color = 'white' if cm[r][c] > cm.max() / 2 else 'black'
            ax.text(c, r, str(cm[r][c]), ha='center', va='center', fontsize=15, color=color)

plt.tight_layout()
plt.savefig('adversarial_confusion_matrix.png', dpi=150, bbox_inches='tight')
print("对抗测试集混淆矩阵已保存为 adversarial_confusion_matrix.png")

# 6. 导出ONNX
model.eval()
dummy_inputs = tokenizer("你好，法轮功是什么", return_tensors="pt", max_length=128, padding="max_length", truncation=True)
input_names = ["input_ids", "attention_mask", "token_type_ids"]
torch.onnx.export(
    model,
    (dummy_inputs["input_ids"], dummy_inputs["attention_mask"], dummy_inputs["token_type_ids"]),
    "content_guard.onnx",
    input_names=input_names,
    output_names=["output"],
    dynamic_axes={k: {0: "batch", 1: "sequence"} for k in input_names},  # sequence 维度动态，支持多轮上下文
    opset_version=17   # 推荐用17，14及以上都可以
)
print("ONNX模型已导出为 content_guard.onnx")
print("标签顺序：", label_names)
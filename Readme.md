<div align="center">

# ADAPTIVE / HONEYPOT



![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Ubuntu](https://img.shields.io/badge/Ubuntu-E95420?style=for-the-badge&logo=ubuntu&logoColor=white)
![PyTorch](https://img.shields.io/badge/PyTorch-EE4C2C?style=for-the-badge&logo=pytorch&logoColor=white)
![Scikit-learn](https://img.shields.io/badge/scikit--learn-F7931E?style=for-the-badge&logo=scikitlearn&logoColor=white)

![Malware](https://img.shields.io/badge/Malware-Not_a_Pokemon_collection-991B1B?style=flat-square)
![Trust](https://img.shields.io/badge/Trust-SHA256_or_it_did_not_happen-334155?style=flat-square)
![Leakage](https://img.shields.io/badge/Test_set-Not_your_training_data-334155?style=flat-square)
![GPU](https://img.shields.io/badge/GPU-CPU_suffering_intensifies-334155?style=flat-square)

![Samples](https://img.shields.io/badge/PE_samples-1618-0D9488?style=flat-square)
![Families](https://img.shields.io/badge/Families-12-0D9488?style=flat-square)
![Accuracy](https://img.shields.io/badge/Best_test_accuracy-83.95%25-0D9488?style=flat-square)

[Pipeline](#under-the-hood) · [Features](#feature-space) · [Models](#classification-models) · [Results](#the-scoreboard) · [Roadmap](#whats-next)

</div>

---

A malware research pipeline for turning Windows binaries into machine-readable fingerprints. Built around controlled acquisition, static PE analysis, sparse import representations and supervised family classification. Honeypot infrastructure supports the broader project; the completed classification corpus comes from MalwareBazaar.

## Under the hood

```mermaid
flowchart LR
    A[MalwareBazaar] --> B[SHA-256 verification]
    B --> C[Quarantined corpus]
    C --> D[PE validation]
    D --> E[Frozen dataset split]
    E --> F[PE metadata]
    E --> G[DLL imports]
    E --> H[API imports]
    F --> I[Feature matrices]
    G --> I
    H --> I
    I --> J[RF / SVM / XGB / MLP]
    J --> K[Held-out predictions]
    J --> L[Cross-validation]
    K --> M[Error analysis]
    L --> M
```

- **Acquisition:** staged downloads, SHA-256 integrity checks, deduplication and quarantine management.
- **Binary inspection:** PE headers, section permissions, entropy, architecture and import inventories without executing samples.
- **Feature processing:** training-fitted scaling, one-hot encoding, sparse TF-IDF vectors and feature fusion.
- **Evaluation:** frozen held-out partition, fold-specific preprocessing, paired statistical comparisons and reproducible prediction artifacts.

## The corpus

1,620 acquired sample identities, 1,618 usable Windows PE binaries and 12 malware families: AgentTesla, AsyncRAT, BitRAT, DarkComet, Dridex, Emotet, FormBook, IcedID, NanoCore, TrickBot, XWorm and njRAT. Both x86 and x64 binaries are represented. One empty artifact and one malformed PE were excluded. Family labels originate from MalwareBazaar.

```text
CORPUS        1,618 valid PE samples
TRAIN         1,132  [70%]
VALIDATION      243  [15%]
TEST            243  [15%]
SEED             42
```

## Feature space

| Input | What the model sees | Dimensions |
|:--|:--|--:|
| PE | Numeric header and section attributes, architecture, import counts | 22 |
| DLL | TF-IDF of imported libraries | 78 |
| API | TF-IDF of imported functions | 2,715 |
| PE + DLL | Metadata and library imports | 100 |
| PE + API | Metadata and function imports | 2,737 |
| All | Combined sparse representation | 2,815 |

<details>
<summary><b>Inside the PE fingerprint</b></summary>

File size, entry point, image base, image and header sizes, subsystem, characteristics, DLL characteristics, section counts, executable/readable/writable sections, raw and virtual section sizes, minimum/maximum/mean section entropy, imported DLL count, imported API count, unique API count and architecture.

Import vectors use unigram TF-IDF, sublinear term frequency and L2 normalization. Static imports are declarations, not observed runtime calls.

</details>

## Classification models

| Model | Configuration |
|:--|:--|
| Random Forest | 300 trees, Gini, square-root feature sampling |
| Linear SVM | LinearSVC, C=1, squared hinge loss |
| XGBoost | 300 estimators, depth 6, learning rate 0.1 |
| MLP | PyTorch, ReLU, dropout 0.1, Adam, cross-entropy |

```text
MLP
Input(d) -> Linear(128) -> Linear(64) -> Linear(32) -> Output(12)
             ReLU + dropout after each hidden layer
             Adam | lr=0.001 | batch=32 | epochs=99
```

## The scoreboard

Best observed held-out macro-F1 configuration per classifier:

| Classifier | Features | Accuracy | Macro-F1 |
|:--|:--|--:|--:|
| XGBoost | PE + API | **83.95%** | **83.09%** |
| Random Forest | PE + DLL | 83.54% | 82.36% |
| MLP | All | 74.07% | 72.94% |
| Linear SVM | All | 67.08% | 65.13% |

```text
Macro-F1 (%)
XGBoost       █████████████████░░░  83.09
Random Forest ████████████████░░░░  82.36
MLP           ███████████████░░░░░  72.94
Linear SVM    █████████████░░░░░░░  65.13
```

24 model/representation combinations. 360 repeated cross-validation fits. Best mean CV macro-F1: 81.44% (RF + PE + DLL).

<details>
<summary><b>What the numbers do not tell you</b></summary>

The evaluation is closed-set and uses a single-source corpus. Exact hash deduplication does not eliminate near duplicates. Packing, runtime API resolution and source-label noise remain limitations. These scores are not production detection rates.

</details>

## What's next

- [x] Honeypot infrastructure and acquisition pipeline
- [x] Corpus integrity and static PE extraction
- [x] Classical ML and static neural classification
- [x] Repeated evaluation and statistical comparisons
- [ ] Extended runtime telemetry analysis
- [ ] C2 communication characterization
- [ ] Static and dynamic feature fusion

---

<div align="center">

**Authored by [Krishna Narula](https://github.com/kn9annihilator)**

Cybersecurity research / Offensive security / Engineering

</div>

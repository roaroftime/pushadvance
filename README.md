# PUSHAN artifact release

> **This is a fork** ([roaroftime/pushandvance](https://github.com/roaroftime/pushandvance)) that adds recovery of
> source-level branch conditions on top of upstream's CFG recovery: a VMProtect-virtualized
> `for (i = 0; i < 5; i++) k = k + 1;` now decompiles to that loop instead of a hundred lines of VM-stack
> arithmetic. See [DEVIRT_NOTES.md](DEVIRT_NOTES.md) for what was added, how it is checked, and
> `tools/dev.sh` for a one-minute decompile-only test loop. Everything below is upstream's README.

We maintain the upstream PUSHAN port in [angr/angr#7680](https://github.com/angr/angr/pull/7680), which we plan to merge into angr.

PUSHAN recovers CFGs and C-like pseudocode from virtualization-obfuscated binaries. This release contains:

| Component | Location |
| --- | --- |
| PUSHAN tool and its dependencies | `pushan/` |
| Sample configurations, inputs and available reference results | `samples/` |
| CFG similarity evaluator, reference datasets and tests | `pushan-eval/` |

The Dockerfile installs the required Python environments. PUSHAN's original contributions are licensed under [BSD-2-Clause](LICENSE). Third-party components and samples retain their respective licenses and redistribution restrictions; see [notices](NOTICES.md).

## Citation

Paper: [PUSHAN (NDSS 2027, PDF)](https://yancomm.net/papers/2027%20-%20NDSS%20-%20Pushan.pdf).

If you use PUSHAN in your research, please cite:

```bibtex
@inproceedings{sudhir2027pushan,
  title={{PUSHAN}: Trace-Free Deobfuscation of Virtualization-Obfuscated Binaries},
  author={Sudhir, Ashwin and Basque, Zion Leonahenahe and Gibbs, Wil and Bajaj, Ati Priya and Singaria, Pulkit Singh and Zakocs, Mitchell and Hu, Jie and Schloegel, Moritz and Bao, Tiffany and Doup{\'e}, Adam and Shoshitaishvili, Yan and Wang, Ruoyu},
  booktitle={Network and Distributed System Security Symposium (NDSS)},
  year={2027}
}
```

## Build and start Docker

Use Docker on Linux amd64 (x86-64). From the repository root, build the image:

```sh
docker build -t pushan-artifact:latest .
```

From the repository root, start a shell with PUSHAN installed and the release directory mounted:

```sh
docker run -it --rm -v "$PWD:/work" pushan-artifact:latest
```

The `-v "$PWD:/work"` option shares the current host directory (`$PWD`) at `/work` inside the container, including the bundled sample scripts and inputs. PUSHAN and its dependencies are already installed in the image. Changes under `/work` are immediately visible on the host and remain after the container exits. The first build needs internet access to download the Ubuntu base image, system packages and Python dependencies. Run the same Docker command whenever you need another shell.

The container runs as root by default. Add `--user "$(id -u):$(id -g)"` if you want new files owned by your host user, or `--network none` to run offline.

The image contains two separate virtual environments because PUSHAN and the evaluator require different angr versions:

| Task | Environment | angr version |
| --- | --- | --- |
| Run sample analysis scripts | `/opt/pushan` | `9.2.83.dev0` |
| Run pushan-eval | `/opt/eval` | `9.2.100` |

Docker initially puts `/opt/pushan/bin` first on `PATH`, so plain `python` already selects PUSHAN. The commands below explicitly activate the appropriate environment so switching between tasks is clear.

## Run a sample

Inside the container:

```sh
source /opt/pushan/bin/activate
cd /work/samples/just_if_vmp
python script.py
```

Each sample's `script.py` contains its default analysis settings. To run another sample, change to its directory under `/work/samples/` and run `python script.py`.

Results are written alongside the script. For this example, inspect these files directly on the host:

```text
samples/just_if_vmp/last_decomp_result.c
samples/just_if_vmp/raw_ail_pickle.pickle
```

## Tigress large-scale evaluation

`samples/tigress-large-scale/` contains the 1000 Tigress-virtualized binaries from the large-scale evaluation, the paper's per-sample results and the solve scripts. Run one sample with `./run_sample.sh <sample>` from that directory in the `/opt/pushan` environment. See its [README](samples/tigress-large-scale/README.md), which also explains how to get Tigress 2.2 to generate new samples.

## VirusTotal case studies

The four VMProtect case studies in Section VIII-F and Appendix C of the [paper](https://yancomm.net/papers/2027%20-%20NDSS%20-%20Pushan.pdf) have their configurations and reference C results directly under `samples/`. The original VirusTotal files are **not distributed**. Users with VirusTotal download access can obtain the originals through the reports below:

| Sample directory | Original (SHA-256 / VirusTotal) |
| --- | --- |
| `diskgen` | [47ae162c83cfc2302f795774aa19fb5090817362781643224157e285244eb295](https://www.virustotal.com/gui/file/47ae162c83cfc2302f795774aa19fb5090817362781643224157e285244eb295) |
| `cnicdriver_sys_b97fee512e` | [b97fee512e8f5611aa23a86bbbad3844556ddfe191c331e93cccef2603825d5e](https://www.virustotal.com/gui/file/b97fee512e8f5611aa23a86bbbad3844556ddfe191c331e93cccef2603825d5e) |
| `multikey_sys_0c7806ff` | [0c7806ff710d34d12075d8d0b728a58723fbcb3b3f9ef94ef5a247eeed94f0d6](https://www.virustotal.com/gui/file/0c7806ff710d34d12075d8d0b728a58723fbcb3b3f9ef94ef5a247eeed94f0d6) |
| `pchunter_1_0_0_5_2018_04_c82ecb56a7` | [c82ecb56a7ebd461c99e9c292861105eb7c49c88dac5d3ea853035654be88a62](https://www.virustotal.com/gui/file/c82ecb56a7ebd461c99e9c292861105eb7c49c88dac5d3ea853035654be88a62) |

The `diskgen` case study (Section VIII-F, reference [45]) analyzes a VMProtect-protected DiskGenius crack obtained from VirusTotal. Its `script.py` uses the included memory dump, `diskgen_00007FF74DA70000.bin`, so downloading the original is optional for running the supplied analysis. The hash above identifies the original executable, not the memory dump.

For CNICDriver, PCHunter and MultiKey (Appendix C), obtain each required original privately and place it beside the matching `script.py`, using its SHA-256 as the filename.

Use the `/opt/pushan` environment for all four samples. Change to the corresponding directory under `/work/samples/` and run `python script.py`. The original filenames are excluded from Git and Docker builds. Keep the originals private.

## Evaluate CFG similarity

`pushan-eval/` contains the CFG similarity evaluator, reference datasets and tests. Its separate angr dependency is in `pushan-eval/pushan-eval-angr/`.

Inside the same container, run the bundled reference evaluation:

```sh
source /opt/eval/bin/activate
cd /work/pushan-eval
python tests/test_deobfuscation_eval.py
```

These tests score the bundled saved CFGs. To return to sample analysis in the same shell, run `source /opt/pushan/bin/activate`. See the [evaluator README](pushan-eval/README.md) for further usage instructions.

To score a fresh result, use [evaluate_on_files](pushan-eval/pushan_eval/evaluate.py) in the `/opt/eval` environment with the generated `raw_ail_pickle.pickle`, a matching unobfuscated binary, its **original function address** and appropriate call-name mappings.

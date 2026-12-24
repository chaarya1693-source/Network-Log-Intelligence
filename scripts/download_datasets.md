# Dataset Download Instructions (CIC-IDS2017 & CIC-DDoS2019)

Datasets are stored outside git under `data/` (already listed in `.gitignore`) and are **not** auto-downloaded.

## 1. CIC-IDS2017 (MachineLearningCVE Flow CSVs)
1. Review the official Canadian Institute for Cybersecurity (CIC) dataset terms and license at the University of New Brunswick:
   `https://www.unb.ca/cic/datasets/ids-2017.html`
2. Download the `MachineLearningCSV.zip` archive (contains day-by-day flow CSVs: Monday Benign, Tuesday BruteForce, Wednesday DoS, Thursday Web/Infiltration, Friday Bot/PortScan/DDoS).
3. Extract into `data/cic_ids2017/`:
   ```bash
   mkdir -p data/cic_ids2017
   unzip MachineLearningCSV.zip -d data/cic_ids2017/
   ```
4. Train models using the Makefile targets (or pass `--csv-dir data/cic_ids2017`):
   ```bash
   make train-if
   make train-rf
   make train-seq
   ```

## 2. CIC-DDoS2019 (Optional for Stage 4 Evaluation)
1. Review terms at `https://www.unb.ca/cic/datasets/ddos-2019.html`.
2. Place downloaded CSVs under `data/cic_ddos2019/`.


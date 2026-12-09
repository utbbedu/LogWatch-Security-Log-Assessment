# Demo

A short walkthrough of the tool running end to end.

1. Install and configure:
   ```
   pip install -r requirements.txt
   export QWEN_BASE_URL="http://your-server:8000/v1"
   export QWEN_API_KEY="your-api-key"
   ```
2. Show the help so viewers see the options:
   ```
   python logtriage.py --help
   ```
3. Run it on a real log and generate a rule:
   ```
   python logtriage.py --input ssh_auth_log.txt --output results.csv --rule sigma --rule-out rule.txt
   ```
4. Open `results.csv` and `rule.txt` to show the output.
5. Run the tests to show they pass:
   ```
   python -m pytest
   ```
6. Run the Semgrep static analysis scan:
   ```
   semgrep scan --config auto logtriage.py
   ```

## Example run

```
$ python logtriage.py --input ssh_auth_log.txt --rule sigma --rule-out rule.txt
Connected. Model: Qwen/Qwen2.5-Coder-7B-Instruct
Assessing 200 entries from ssh_auth_log.txt ...
  BENIGN     121
  SUSPICIOUS  58
  MALICIOUS   21
Wrote triage_results.csv
Wrote rule.txt
```
1. Install and configure:
![Step 1 screenshot](Demo%20Images/1-1.png)
Replace with your own.
![Step 1-2 screenshot](Demo%20Images/1-2.png)

2. Show the help:
![Step 2 screenshot](Demo%20Images/2-1.png)

3.
![Step 3 screenshot](Demo%20Images/3-1.png)

4.
![Step 4 screenshot](Demo%20Images/4-1.png)

3.
![Step 5 screenshot](Demo%20Images/5-1.png)

6.
![Step 6 screenshot](Demo%20Images/6-1.png)

logtriage.py reads a security log file, asks a coding model to classify each entry by threat level and a one-sentence reason, prints a summary, saves the results, and can generate a detection rule from the findings. What I'll look into doing is adding a notice or some sort of progress indicator when it goes through larger reports.

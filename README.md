# 🔐 Password Strength Checker

A simple command-line tool written in Python that analyses password strength using
**length**, **entropy** and **character variety**, then gives a score out of 100,
a verdict and suggestions to improve.

Built as part of my cybersecurity internship project.

## Features

- Entropy calculation: `length × log2(character pool size)`
- Score out of 100 and verdict (Very Weak → Very Strong)
- Detects common passwords, including leetspeak versions (`P@ssw0rd`)
- Detects sequences (`abcd`, `1234`, `qwer`) and repeated characters (`aaa`)
- Estimated offline crack time
- Hidden input with `getpass`; the password is never stored or logged
- No external dependencies

## Usage

```bash
git clone https://github.com/<your-username>/password-strength-checker.git
cd password-strength-checker
python main.py
```

## Example

```
🔐 Password Strength Checker 🔐
Enter a password to check (hidden):

--- Password Analysis ---
Length:     9
Entropy:    53.59 bits
Score:      65 / 100
Verdict:    Strong
Crack time: ~8 days (offline attack estimate)

Suggestions:
  - Use at least 12 characters (16+ is better).
  - Add symbols such as ! @ # $ %.
```

## How the score works

| Component | Max points | Full marks at |
|-----------|-----------|---------------|
| Length    | 30        | 16+ characters |
| Entropy   | 50        | 80+ bits |
| Variety   | 20        | lowercase, uppercase, digits, symbols (5 each) |

Penalties: common password (capped at 10), sequences (-15), repeats (-10).

## Run tests

```bash
python -m unittest -v
```

## Limitations

Entropy assumes random characters, so it overestimates human-chosen passwords.
The common-password list is small; a larger wordlist (e.g. RockYou) could be added.

## Future improvements

- Load a large wordlist from a file
- Check against the Have I Been Pwned API (k-anonymity)
- GUI version with Tkinter

## License

MIT

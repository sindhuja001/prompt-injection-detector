# 🛡️ Prompt Injection Detector

A Python-based security application designed to detect and block adversarial prompt injection attacks targeting Large Language Models (LLMs).

The project analyzes user prompts, identifies suspicious instructions, detects jailbreak attempts, and classifies potential security threats.

## 🚀 Features

- **Prompt Analysis:** Analyzes input prompts for suspicious instructions.
- **Injection Detection:** Identifies common prompt injection patterns.
- **Jailbreak Detection:** Detects attempts to bypass AI safety restrictions.
- **Threat Classification:** Classifies prompts as Allowed or Blocked.
- **Risk Score:** Provides a risk score for analyzed prompts.
- **Matched Rules:** Displays the security rules triggered by the input.
- **Web Interface:** Interactive frontend built using Flask.
- **REST API:** Allows other applications to access the detection functionality.

## 🖥️ Web Application

The project includes a Flask-based web interface where users can enter prompts and analyze potential security threats.

### How it works

1. Enter a prompt in the text area.
2. Click the Analyze button.
3. The backend analyzes the input.
4. The application displays the detection result.
5. View the risk score and matched security rules.

## 🛠️ Technologies Used

- Python
- Flask
- HTML
- CSS
- JavaScript
- Pytest
- Gunicorn

## 📂 Project Structure

```text
prompt-injection-detector/
│
├── injection_detector/
│   └── Detection modules
│
├── tests/
│   └── Test cases
│
├── static/
│   └── index.html
│
├── app.py
├── requirements.txt
├── render.yaml
├── pyproject.toml
├── README.md
├── LICENSE
└── .gitignore
```

## ⚙️ Installation

### 1. Clone the repository

```bash
git clone https://github.com/sindhuja001/prompt-injection-detector.git
```

### 2. Navigate to the project folder

```bash
cd prompt-injection-detector
```

### 3. Install dependencies

```bash
py -m pip install -r requirements.txt
```

### 4. Run the application

```bash
py app.py
```

### 5. Open in your browser

```text
http://localhost:5000
```

## 🧪 Testing

Run the test suite using:

```bash
py -m pytest
```

## 🔌 API Usage

The application provides an
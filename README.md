# A Hybrid Machine Learning and Rule-Based SQL Injection Detection and Prevention Framework for Real-Time Web Application Security

## Overview

SQL Injection (SQLi) remains one of the most critical web application security vulnerabilities, allowing attackers to manipulate database queries and gain unauthorized access to sensitive information. This project presents a **Hybrid Machine Learning and Rule-Based SQL Injection Detection and Prevention Framework** that combines the strengths of machine learning algorithms with traditional rule-based detection techniques to identify and prevent SQL injection attacks in real time.

The framework analyzes user input using both a trained machine learning model and predefined SQL injection rules. By integrating these approaches, the system improves detection accuracy, reduces false positives, and provides enhanced protection for web applications.

---

## Features

* Hybrid SQL Injection Detection (Machine Learning + Rule-Based Analysis)
* Real-time Input Validation
* Detection of Common SQL Injection Patterns
* Machine Learning-Based Classification of SQL Queries
* Automatic Blocking of Malicious Requests
* Secure Database Interaction
* User-Friendly Web Interface
* Detection Logging and Monitoring
* Improved Detection Accuracy with Reduced False Positives

---

## Project Architecture

```
                    User Input
                         │
                         ▼
               Input Preprocessing
                         │
            ┌────────────┴────────────┐
            ▼                         ▼
     Rule-Based Engine        Machine Learning Model
            │                         │
            └────────────┬────────────┘
                         ▼
                Hybrid Decision Engine
                         │
          ┌──────────────┴──────────────┐
          ▼                             ▼
   Malicious Query                Legitimate Query
      Blocked                         Executed
```

---

## Technologies Used

| Technology     | Purpose                   |
| -------------- | ------------------------- |
| Python         | Backend Development       |
| Flask          | Web Application Framework |
| Scikit-learn   | Machine Learning Model    |
| Pandas         | Data Processing           |
| NumPy          | Numerical Computation     |
| HTML5          | Frontend                  |
| CSS3           | User Interface Styling    |
| JavaScript     | Client-side Functionality |
| SQLite / MySQL | Database                  |
| Git & GitHub   | Version Control           |

---

## Machine Learning Workflow

1. Dataset Collection
2. Data Preprocessing
3. Feature Extraction
4. Model Training
5. Model Evaluation
6. Rule-Based Analysis
7. Hybrid Decision Making
8. Real-Time Detection

---

## Rule-Based Detection

The framework checks user input against known SQL injection patterns, including:

* `' OR '1'='1`
* `UNION SELECT`
* `DROP TABLE`
* `DELETE FROM`
* SQL Comments (`--`, `#`, `/* */`)
* Stacked Queries
* Boolean-Based SQL Injection
* Time-Based SQL Injection

---

## Project Workflow

1. User enters an SQL query through the web interface.
2. The input is preprocessed.
3. The Rule-Based Engine checks for known attack signatures.
4. The Machine Learning model classifies the query.
5. The Hybrid Decision Engine combines both results.
6. If the query is malicious, it is blocked.
7. If the query is legitimate, it is allowed to execute securely.

---

## Installation

### Clone the Repository

```bash
git clone https://github.com/Samyuktha-Veeramani/hybrid-sql-injection-detection-framework.git
```

### Navigate to the Project Directory

```bash
cd hybrid-sql-injection-detection-framework
```

### Create a Virtual Environment

```bash
python -m venv venv
```

### Activate the Virtual Environment

**Windows**

```bash
venv\Scripts\activate
```

**Linux/macOS**

```bash
source venv/bin/activate
```

### Install Dependencies

```bash
pip install -r requirements.txt
```

### Run the Application

```bash
python app.py
```

---

## Screenshots

Add screenshots of the following pages inside a `screenshots` folder:

* Home Page
* Login Page
* SQL Query Testing Interface
* Detection Result
* Attack Prevention Page
* Dashboard (if applicable)

---

## Project Objectives

* Detect SQL Injection attacks in real time.
* Improve web application security.
* Reduce false positives using a hybrid detection approach.
* Combine machine learning with traditional rule-based techniques.
* Provide a scalable and efficient security solution.

---

## Future Enhancements

* Deep Learning-Based SQL Injection Detection
* Cross-Site Scripting (XSS) Detection
* Cross-Site Request Forgery (CSRF) Protection
* Cloud Deployment (AWS/Azure)
* REST API Integration
* Multi-Database Support
* Security Analytics Dashboard
* SIEM Integration

---

## Repository Structure

```
hybrid-sql-injection-detection-framework/
│
├── app.py
├── requirements.txt
├── README.md
├── models/
├── dataset/
├── templates/
├── static/
├── screenshots/
├── utils/
├── rules/
└── venv/
```

---

## Author

**Samyuktha Veeramani**

Bachelor of Engineering – Computer Science and Engineering

Final Year Project

---

## License

This project is developed for academic and educational purposes as part of the Bachelor of Engineering (Computer Science and Engineering) curriculum.

---

## Acknowledgements

* Scikit-learn
* Flask
* Python Software Foundation
* Open Source Community
* GitHub

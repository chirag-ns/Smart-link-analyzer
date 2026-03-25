# Smart Link Risk Analyzer

A beginner-friendly cybersecurity web application built with Python (Flask) and HTML/CSS/JS. This tool analyzes URLs in real-time to detect potential phishing, bad patterns, and security risks.

---

## 🚀 How to Execute the Code

### 1. Prerequisites
Ensure you have Python installed on your Windows machine. You will also need to install the required Python packages.

Open your PowerShell or Command Prompt terminal, navigate to this project folder, and run:
```bash
pip install flask python-whois
```

### 2. Start the Application
To run the server locally, make sure your terminal is inside the project directory:
```text
c:\Users\HP\OneDrive\Desktop\anti gravity files\smart link analyser
```
Then, execute the following command:
```bash
python app.py
```
You will see output indicating that the Flask development server is running on `http://127.0.0.1:5000`.

---

## 🌐 How to Access and Use the Application

1. **Open your Web Browser**: While the terminal is still running, open your preferred web browser (e.g., Chrome, Edge).
2. **Access the Local Server**: Type the following address into your URL bar and hit Enter:
   👉 **`http://127.0.0.1:5000`**
3. **Analyze a Link**:
   - You will see the "Smart Link Risk Analyzer" interface.
   - Enter any URL (e.g., `https://india.gov.in` or `http://suspicious-bank-login.com`) into the text box.
   - Click the **Check Risk** button.
4. **Read the Results**: The app will instantly display a visual scorecard.
   - **Green (Safe)**: The link is trusted.
   - **Yellow (Suspicious)**: The link has potentially sketchy properties; be cautious.
   - **Red (Dangerous)**: The link has heavy risk factors (no HTTPS, deceptive words, etc.); do not visit it!

---

## 🛠 Project Structure
- `app.py`: The Python Flask backend that runs the logic, domain lookups, and security heuristics.
- `templates/index.html`: The frontend user interface skeleton.
- `static/style.css`: The styling elements including colors, background gradients, and font families.

#!/bin/bash
# Launch OWASP Scanner Streamlit Interface

echo "🔒 Starting OWASP Top 10 2025 Scanner..."
echo ""

# Check if streamlit is installed
if ! command -v streamlit &> /dev/null; then
    echo "❌ Streamlit not found. Installing dependencies..."
    pip install -r requirements.txt
fi

# Run the app
streamlit run app.py --server.port 8501 --server.address localhost --theme.base dark


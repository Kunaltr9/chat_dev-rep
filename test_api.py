#!/usr/bin/env python
"""
Simple test script to verify API is working
"""
import os
import time
import requests
from threading import Thread

# Set environment
os.environ['GROQ_API_KEY'] = os.getenv('GROQ_API_KEY', 'test-key')

# Import and run app
from api_server import app, initialize_app

def run_server():
    """Run the Flask server"""
    if initialize_app():
        print("\n🚀 Starting Flask development server...")
        app.run(host='127.0.0.1', port=5000, debug=False, use_reloader=False)
    else:
        print("❌ Failed to initialize")

if __name__ == '__main__':
    # Start server in a thread
    server_thread = Thread(target=run_server, daemon=True)
    server_thread.start()
    
    # Wait for server to start
    time.sleep(5)
    
    # Test endpoint
    try:
        print("\n✅ Testing /api/health endpoint...")
        response = requests.get('http://127.0.0.1:5000/api/health', timeout=5)
        print(f"Status: {response.status_code}")
        print(f"Response: {response.json()}")
    except Exception as e:
        print(f"❌ Error: {e}")
    
    # Keep the thread alive
    server_thread.join()

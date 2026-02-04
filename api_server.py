"""
Security Analytics Dashboard - Backend API Server
==================================================
Flask-based REST API to serve the Security Analytics Dashboard
Replaces Gradio with a modern, scalable backend API
"""

import os
import json
from flask import Flask, request, jsonify
from flask_cors import CORS
from dotenv import load_dotenv
from datetime import datetime
import traceback

# Load environment
load_dotenv()

# Import analytics components
from appp import WatermarkAnalyzer, load_watermark_data

# Try to import database components if available
try:
    from db_config import initialize_mariadb_connection, load_data_from_mariadb
    DB_AVAILABLE = True
except ImportError:
    DB_AVAILABLE = False

# Initialize Flask app
app = Flask(__name__)
CORS(app)

# Global analyzer instance
analyzer = None
api_key = None

def initialize_app():
    """Initialize the Flask app with analyzer and database"""
    global analyzer, api_key
    
    try:
        print("🚀 Initializing Security Analytics API Server...")
        
        # Load API key
        api_key = os.getenv("GROQ_API_KEY")
        if not api_key:
            raise ValueError("GROQ_API_KEY not found in environment")
        
        # Load data from CSV files
        print("📊 Loading watermark/DLP data from CSV files...")
        capture_df, clip_df, access_df = load_watermark_data()
        
        # Initialize analyzer
        print("🔍 Initializing watermark analyzer...")
        analyzer = WatermarkAnalyzer(capture_df, clip_df, access_df)
        
        # Try to connect to MariaDB if available
        if DB_AVAILABLE:
            try:
                print("🔗 Initializing MariaDB connection...")
                initialize_mariadb_connection()
                load_data_from_mariadb()
                print("✅ MariaDB connection successful")
            except Exception as e:
                print(f"⚠️  MariaDB not available: {e}")
        
        print("✅ API Server initialized successfully")
        return True
    except Exception as e:
        print(f"❌ Initialization error: {e}")
        traceback.print_exc()
        return False


# ============================================================================
# API ENDPOINTS
# ============================================================================

@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'ok',
        'service': 'Security Analytics Dashboard API',
        'timestamp': datetime.now().isoformat()
    })


@app.route('/api/stats', methods=['GET'])
def get_stats():
    """Get dashboard statistics"""
    try:
        if not analyzer:
            return jsonify({'error': 'Analyzer not initialized'}), 500
        
        # Get findings from analyzer methods
        capture_findings = analyzer.detect_capture_attempts()
        clipboard_findings = analyzer.analyze_clipboard_activity()
        anomalies = analyzer.detect_anomalies()
        summary = analyzer.generate_summary()
        
        # Count high risk items from findings
        high_risk = len([f for f in capture_findings if f.get('severity') == 'HIGH'])
        suspicious = len([f for f in clipboard_findings if f.get('severity') == 'HIGH'])
        
        stats = {
            'screen_captures': len(analyzer.capture_df),
            'clipboard_events': len(analyzer.clip_df),
            'user_access': len(analyzer.access_df),
            'high_risk_count': high_risk,
            'suspicious_count': suspicious,
            'anomaly_count': len(anomalies),
            'summary': summary
        }
        
        return jsonify(stats)
    except Exception as e:
        print(f"Error in get_stats: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500


@app.route('/api/analyze', methods=['POST'])
def analyze_logs():
    """Analyze logs and return findings"""
    try:
        if not analyzer:
            return jsonify({'error': 'Analyzer not initialized'}), 500
        
        data = request.json or {}
        query = data.get('query', '')
        analysis_type = data.get('type', 'general')
        
        # Get all findings from analyzer
        findings = {
            'captures': analyzer.detect_capture_attempts(),
            'clipboard': analyzer.analyze_clipboard_activity(),
            'sessions': analyzer.analyze_user_sessions(),
            'anomalies': analyzer.detect_anomalies(),
            'summary': analyzer.generate_summary()
        }
        
        return jsonify({
            'success': True,
            'query': query,
            'type': analysis_type,
            'results': findings,
            'timestamp': datetime.now().isoformat()
        })
    except Exception as e:
        print(f"Error in analyze_logs: {e}")
        return jsonify({'error': str(e), 'success': False}), 500


@app.route('/api/chat', methods=['POST'])
def chat():
    """Chat endpoint with LLM integration"""
    try:
        if not analyzer or not api_key:
            return jsonify({'error': 'Service not initialized'}), 500
        
        from langchain_groq import ChatGroq
        
        data = request.json or {}
        message = data.get('message', '')
        
        if not message:
            return jsonify({'error': 'Message required'}), 400
        
        # Initialize Groq LLM
        llm = ChatGroq(
            api_key=api_key,
            model_name="llama-3.3-70b-versatile",
            temperature=0.1,
        )
        
        # Get context from analyzer findings
        findings = {
            'captures': analyzer.detect_capture_attempts()[:5],
            'clipboard': analyzer.analyze_clipboard_activity()[:5],
            'anomalies': analyzer.detect_anomalies()[:5],
            'summary': analyzer.generate_summary()
        }
        
        # Build prompt
        prompt = f"""You are a Security Analytics Assistant analyzing watermark and DLP logs.

User Query: {message}

Relevant Findings:
{json.dumps(findings, indent=2)[:2000]}

Provide actionable security insights based on the data."""
        
        # Get LLM response
        response = llm.invoke([{'role': 'user', 'content': prompt}])
        
        return jsonify({
            'success': True,
            'message': message,
            'response': response.content,
            'timestamp': datetime.now().isoformat()
        })
    except Exception as e:
        print(f"Error in chat: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e), 'success': False}), 500


@app.route('/api/logs/<log_type>', methods=['GET'])
def get_logs(log_type):
    """Get specific log type"""
    try:
        if not analyzer:
            return jsonify({'error': 'Analyzer not initialized'}), 500
        
        limit = request.args.get('limit', 100, type=int)
        
        # Convert dataframes to JSON-serializable format
        if log_type == 'screen_capture':
            logs = analyzer.capture_df.head(limit).to_dict('records')
        elif log_type == 'clipboard':
            logs = analyzer.clip_df.head(limit).to_dict('records')
        elif log_type == 'user_access':
            logs = analyzer.access_df.head(limit).to_dict('records')
        else:
            return jsonify({'error': 'Invalid log type'}), 400
        
        return jsonify({
            'type': log_type,
            'count': len(logs),
            'logs': logs
        })
    except Exception as e:
        print(f"Error in get_logs: {e}")
        return jsonify({'error': str(e)}), 500


@app.route('/api/alerts', methods=['GET'])
def get_alerts():
    """Get security alerts and anomalies"""
    try:
        if not analyzer:
            return jsonify({'error': 'Analyzer not initialized'}), 500
        
        alerts = []
        
        # Get findings from analyzer
        capture_findings = analyzer.detect_capture_attempts()
        clipboard_findings = analyzer.analyze_clipboard_activity()
        anomalies = analyzer.detect_anomalies()
        
        # Add capture findings as alerts
        for finding in capture_findings[:10]:
            if finding.get('severity') in ['HIGH', 'MEDIUM']:
                alerts.append({
                    'type': 'SCREEN_CAPTURE',
                    'severity': finding.get('severity'),
                    'message': finding.get('details'),
                    'user': finding.get('user'),
                    'timestamp': datetime.now().isoformat()
                })
        
        # Add clipboard findings as alerts
        for finding in clipboard_findings[:10]:
            if finding.get('severity') in ['HIGH', 'MEDIUM']:
                alerts.append({
                    'type': 'CLIPBOARD_ACTIVITY',
                    'severity': finding.get('severity'),
                    'message': finding.get('details'),
                    'user': finding.get('user'),
                    'timestamp': datetime.now().isoformat()
                })
        
        # Add anomalies as alerts
        for anomaly in anomalies[:10]:
            alerts.append({
                'type': 'ANOMALY',
                'severity': anomaly.get('severity', 'MEDIUM'),
                'message': anomaly.get('message'),
                'user': anomaly.get('user'),
                'timestamp': datetime.now().isoformat()
            })
        
        return jsonify({
            'count': len(alerts),
            'alerts': sorted(alerts, key=lambda x: x.get('timestamp', ''), reverse=True)
        })
    except Exception as e:
        print(f"Error in get_alerts: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500


@app.route('/api/dashboard', methods=['GET'])
def get_dashboard_data():
    """Get all dashboard data"""
    try:
        if not analyzer:
            return jsonify({'error': 'Analyzer not initialized'}), 500
        
        # Get stats
        capture_findings = analyzer.detect_capture_attempts()
        clipboard_findings = analyzer.analyze_clipboard_activity()
        anomalies = analyzer.detect_anomalies()
        summary = analyzer.generate_summary()
        
        dashboard = {
            'stats': {
                'screen_captures': len(analyzer.capture_df),
                'clipboard_events': len(analyzer.clip_df),
                'user_access': len(analyzer.access_df),
                'high_risk_count': len([f for f in capture_findings if f.get('severity') == 'HIGH']),
                'suspicious_count': len([f for f in clipboard_findings if f.get('severity') == 'HIGH']),
                'anomaly_count': len(anomalies),
            },
            'recent_logs': {
                'screen_capture': analyzer.capture_df.head(5).to_dict('records'),
                'clipboard': analyzer.clip_df.head(5).to_dict('records'),
                'user_access': analyzer.access_df.head(5).to_dict('records')
            },
            'findings': {
                'captures': capture_findings[:10],
                'clipboard': clipboard_findings[:10],
                'anomalies': anomalies[:10]
            },
            'summary': summary,
            'timestamp': datetime.now().isoformat()
        }
        
        return jsonify(dashboard)
    except Exception as e:
        print(f"Error in get_dashboard_data: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500


# ============================================================================
# ERROR HANDLERS
# ============================================================================

@app.errorhandler(404)
def not_found(error):
    return jsonify({'error': 'Endpoint not found'}), 404


@app.errorhandler(500)
def internal_error(error):
    return jsonify({'error': 'Internal server error'}), 500


# ============================================================================
# MAIN
# ============================================================================

if __name__ == '__main__':
    print("\n" + "="*60)
    print("🛡️  SECURITY ANALYTICS DASHBOARD - API SERVER")
    print("="*60 + "\n")
    
    if initialize_app():
        print("\n✅ Security Analytics API Server ready!")
        print("🔗 Running on http://127.0.0.1:5000")
        print("📊 Dashboard will be served at http://127.0.0.1:5174")
        print("\nAvailable endpoints:")
        print("  GET  /api/health - Health check")
        print("  GET  /api/stats - Dashboard statistics")
        print("  GET  /api/dashboard - Complete dashboard data")
        print("  POST /api/analyze - Analyze logs")
        print("  POST /api/chat - Chat with LLM")
        print("  GET  /api/logs/{type} - Get specific logs (screen_capture/clipboard/user_access)")
        print("  GET  /api/alerts - Get security alerts")
        print("\n" + "="*60)
        print("Starting Flask server...\n")
        
        try:
            app.run(
                host='0.0.0.0',
                port=5000,
                debug=False,
                use_reloader=False,
                threaded=True
            )
        except KeyboardInterrupt:
            print("\n\n✋ Server stopped by user")
        except Exception as e:
            print(f"\n❌ Server error: {e}")
            traceback.print_exc()
    else:
        print("❌ Failed to initialize API server")
        print("Check your configuration and try again.")

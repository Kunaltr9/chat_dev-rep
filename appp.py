"""
Watermark Security Intelligence Chatbot
========================================
A RAG-based chatbot for analyzing Apache logs, detecting anomalies, 
and providing security insights for watermarking/DLP systems.

Technology Stack & Rationale:
-----------------------------
1. LangChain - Orchestrates RAG pipeline, simplifies LLM integration
2. ChromaDB - Lightweight vector database, runs in-memory (perfect for Colab)
3. Sentence-Transformers - Open-source embeddings, no API costs
4. Groq API - Free, fast inference (Llama 3 model)
5. Gradio - Interactive UI that works natively in Colab
6. Pandas - Data manipulation and analysis
7. Plotly - Interactive charts for visualizations
"""

# Fix encoding on Windows
import sys
import io
if sys.stdout.encoding != 'utf-8':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8')

# ============================================================================
# SECTION 1: IMPORTS
# ============================================================================

import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import plotly.express as px
import plotly.graph_objects as go
from collections import Counter
import re
import json
import os
from dotenv import load_dotenv

# Groq imports
try:
    from groq import Groq
    GROQ_AVAILABLE = True
except ImportError:
    GROQ_AVAILABLE = False
    Groq = None

# UI
import gradio as gr

# MariaDB and RAG imports
try:
    from db_config import initialize_mariadb_connection, load_data_from_mariadb
    from rag_system import HybridRAGSystem
    MARIADB_AVAILABLE = True
except ImportError as e:
    print(f"⚠️  MariaDB/RAG modules not available: {e}")
    MARIADB_AVAILABLE = False

# Load environment variables from .env file
load_dotenv()

# ============================================================================
# SECTION 1.5: CONVERSATION MEMORY (GLOBAL)
# ============================================================================
# Initialize global conversation memory for persistent context
# Using a simple list-based approach that works with modern LangChain
conversation_memory = []  # List to store message history

# ============================================================================
# SECTION 1.6: HYBRID RAG SYSTEM (GLOBAL)
# ============================================================================
# Initialize RAG system (will be populated in main())
rag_system = None  # Will be initialized after loading data
use_rag = False  # Flag to enable/disable RAG for queries

# ============================================================================
# SECTION 2: DATA LOADING FROM CSV FILES
# ============================================================================

def load_watermark_data():
    """Load watermark/DLP CSV files from the workspace"""
    
    try:
        # Screen Capture logs (state: capture/block)
        capture_df = pd.read_csv('SCapture-20260109075314-96bD.csv')
        print(f"   📸 Loaded {len(capture_df)} screen capture events")
    except FileNotFoundError:
        print("   ⚠️ SCapture CSV not found, using empty dataframe")
        capture_df = pd.DataFrame()
    
    try:
        # Clipboard activity logs
        clip_df = pd.read_csv('Clip-20260109075812-Lh7k.csv')
        print(f"   📋 Loaded {len(clip_df)} clipboard events")
    except FileNotFoundError:
        print("   ⚠️ Clip CSV not found, using empty dataframe")
        clip_df = pd.DataFrame()
    
    try:
        # User access logs (logon/program events)
        access_df = pd.read_csv('UserAccessLog-20260109075827-DAEu.csv')
        print(f"   👤 Loaded {len(access_df)} user access events")
    except FileNotFoundError:
        print("   ⚠️ UserAccessLog CSV not found, using empty dataframe")
        access_df = pd.DataFrame()
    
    return capture_df, clip_df, access_df

# ============================================================================
# SECTION 3: WATERMARK/DLP ANALYSIS FUNCTIONS
# ============================================================================

class WatermarkAnalyzer:
    """Analyzes watermark/DLP logs for security insights"""
    
    def __init__(self, capture_df, clip_df, access_df):
        self.capture_df = capture_df
        self.clip_df = clip_df
        self.access_df = access_df
    
    def detect_capture_attempts(self):
        """Detect screen capture and screenshot attempts"""
        findings = []
        
        if self.capture_df.empty:
            return findings
        
        # Analyze capture attempts by state
        if 'state' in self.capture_df.columns:
            capture_attempts = self.capture_df[self.capture_df['state'] == 'capture']
            blocked_attempts = self.capture_df[self.capture_df['state'] == 'block']
            
            if len(capture_attempts) > 0:
                # Group by user
                user_captures = capture_attempts.groupby('User Name').size().sort_values(ascending=False)
                
                for user, count in user_captures.items():
                    severity = 'HIGH' if count > 20 else 'MEDIUM' if count > 10 else 'LOW'
                    findings.append({
                        'severity': severity,
                        'type': 'Screen Capture Activity',
                        'details': f'User "{user}" captured {count} screenshots',
                        'user': user,
                        'count': count,
                        'recommendation': f'Review user "{user}" activity and captured content'
                    })
            
            if len(blocked_attempts) > 0:
                user_blocks = blocked_attempts.groupby('User Name').size().sort_values(ascending=False)
                
                for user, count in user_blocks.items():
                    findings.append({
                        'severity': 'MEDIUM',
                        'type': 'Blocked Screenshot Attempt',
                        'details': f'User "{user}" had {count} capture attempts blocked',
                        'user': user,
                        'count': count,
                        'recommendation': 'Watermark protection successfully prevented data exfiltration'
                    })
        
        return findings
    
    def analyze_clipboard_activity(self):
        """Analyze clipboard copy/paste events"""
        findings = []
        
        if self.clip_df.empty:
            return findings
        
        # Group clipboard events by user
        if 'User Name' in self.clip_df.columns:
            user_activity = self.clip_df.groupby('User Name').size().sort_values(ascending=False)
            
            for user, count in user_activity.items():
                severity = 'HIGH' if count > 50 else 'MEDIUM' if count > 20 else 'LOW'
                findings.append({
                    'severity': severity,
                    'type': 'Clipboard Activity',
                    'details': f'User "{user}" performed {count} clipboard operations',
                    'user': user,
                    'count': count,
                    'recommendation': 'Monitor for potential data exfiltration via copy-paste'
                })
        
        # Check for suspicious processes
        if 'Process' in self.clip_df.columns:
            process_activity = self.clip_df.groupby('Process').size().sort_values(ascending=False)
            
            for process, count in list(process_activity.items())[:5]:
                findings.append({
                    'severity': 'INFO',
                    'type': 'Process Clipboard Usage',
                    'details': f'{process}: {count} clipboard operations',
                    'recommendation': 'Verify this application should have clipboard access'
                })
        
        return findings
    
    def analyze_user_sessions(self):
        """Analyze user logon/logoff patterns"""
        findings = []
        
        if self.access_df.empty:
            return findings
        
        if 'state' in self.access_df.columns:
            # User logon events
            logon_events = self.access_df[self.access_df['state'] == 'User logon']
            
            if len(logon_events) > 0:
                user_logons = logon_events.groupby('User Name').size().sort_values(ascending=False)
                
                for user, count in list(user_logons.items())[:10]:
                    findings.append({
                        'type': 'User Logon Activity',
                        'user': user,
                        'count': count,
                        'details': f'{count} logon events'
                    })
            
            # Program events
            program_starts = self.access_df[self.access_df['state'] == 'Program start']
            program_closed = self.access_df[self.access_df['state'] == 'Program closed']
            
            findings.append({
                'type': 'Session Summary',
                'details': f'{len(program_starts)} program starts, {len(program_closed)} program closures',
                'total_events': len(self.access_df)
            })
        
        return findings
    
    def generate_summary(self):
        """Generate watermark system overview"""
        summary = {}
        
        # Screen capture summary
        if not self.capture_df.empty:
            total_captures = len(self.capture_df)
            captures = len(self.capture_df[self.capture_df['state'] == 'capture']) if 'state' in self.capture_df.columns else 0
            blocks = len(self.capture_df[self.capture_df['state'] == 'block']) if 'state' in self.capture_df.columns else 0
            
            summary['total_screen_events'] = total_captures
            summary['successful_captures'] = captures
            summary['blocked_captures'] = blocks
            summary['block_rate'] = f'{(blocks/total_captures*100):.1f}%' if total_captures > 0 else '0%'
            
            if 'User Name' in self.capture_df.columns:
                summary['unique_users_capturing'] = self.capture_df['User Name'].nunique()
                summary['top_users'] = self.capture_df.groupby('User Name').size().nlargest(5).to_dict()
        
        # Clipboard summary
        if not self.clip_df.empty:
            summary['total_clipboard_events'] = len(self.clip_df)
            if 'User Name' in self.clip_df.columns:
                summary['unique_users_clipboard'] = self.clip_df['User Name'].nunique()
        
        # Access summary
        if not self.access_df.empty:
            summary['total_access_events'] = len(self.access_df)
            if 'state' in self.access_df.columns:
                summary['event_types'] = self.access_df['state'].value_counts().to_dict()
        
        return summary
    
    def detect_anomalies(self):
        """Detect unusual patterns in watermark data"""
        anomalies = []
        
        # Detect users with unusually high capture attempts
        if not self.capture_df.empty and 'User Name' in self.capture_df.columns:
            user_capture_counts = self.capture_df.groupby('User Name').size()
            mean_captures = user_capture_counts.mean()
            std_captures = user_capture_counts.std()
            
            # Flag users with captures > mean + 2*std (statistical anomaly)
            if std_captures > 0:
                threshold = mean_captures + (2 * std_captures)
                anomalous_users = user_capture_counts[user_capture_counts > threshold]
                
                for user, count in anomalous_users.items():
                    anomalies.append({
                        'type': 'Unusual Capture Volume',
                        'severity': 'HIGH',
                        'user': user,
                        'count': int(count),
                        'message': f'User "{user}" has {count} capture events (unusually high)',
                        'recommendation': 'Investigate potential data exfiltration attempt'
                    })
        
        # Detect users attempting captures after blocks
        if not self.capture_df.empty and 'state' in self.capture_df.columns:
            blocked_users = self.capture_df[self.capture_df['state'] == 'block']['User Name'].unique()
            
            for user in blocked_users:
                user_data = self.capture_df[self.capture_df['User Name'] == user]
                blocks = len(user_data[user_data['state'] == 'block'])
                captures = len(user_data[user_data['state'] == 'capture'])
                
                if blocks > 3:  # Multiple block attempts
                    anomalies.append({
                        'type': 'Persistent Capture Attempts',
                        'severity': 'MEDIUM',
                        'user': user,
                        'message': f'User "{user}" had {blocks} blocked attempts and {captures} successful captures',
                        'recommendation': 'User may be trying to bypass watermark protection'
                    })
        
        # Detect off-hours activity
        if not self.capture_df.empty and 'Date' in self.capture_df.columns:
            try:
                self.capture_df['DateTime'] = pd.to_datetime(self.capture_df['Date'], format='%m/%d/%Y %H:%M')
                self.capture_df['Hour'] = self.capture_df['DateTime'].dt.hour
                
                # Flag activity between 10 PM and 6 AM
                off_hours = self.capture_df[(self.capture_df['Hour'] >= 22) | (self.capture_df['Hour'] <= 6)]
                
                if len(off_hours) > 0:
                    anomalies.append({
                        'type': 'Off-Hours Activity',
                        'severity': 'MEDIUM',
                        'message': f'{len(off_hours)} capture events during off-hours (10 PM - 6 AM)',
                        'recommendation': 'Review off-hours activity for unauthorized access'
                    })
            except:
                pass  # Skip if date parsing fails
        
        return anomalies
    
    def get_image_details(self):
        """Get detailed list of all captured and blocked images"""
        details = {
            'captured_images': [],
            'blocked_images': []
        }
        
        if self.capture_df.empty:
            return details
        
        # Get all successful captures
        if 'state' in self.capture_df.columns:
            captures = self.capture_df[self.capture_df['state'] == 'capture']
            for _, row in captures.iterrows():
                details['captured_images'].append({
                    'user': row.get('User Name', 'Unknown'),
                    'image_id': row.get('Original image', 'N/A'),
                    'process': row.get('Process', 'N/A'),
                    'date': row.get('Date', 'N/A'),
                    'ip': row.get('IP Address', 'N/A')
                })
            
            # Get all blocked attempts
            blocks = self.capture_df[self.capture_df['state'] == 'block']
            for _, row in blocks.iterrows():
                details['blocked_images'].append({
                    'user': row.get('User Name', 'Unknown'),
                    'original_image': row.get('Original image', 'N/A'),
                    'captured_image': row.get('Captured image', 'N/A'),
                    'process': row.get('Process', 'N/A'),
                    'date': row.get('Date', 'N/A'),
                    'ip': row.get('IP Address', 'N/A')
                })
        
        return details
    
    def get_user_capture_summary(self):
        """Get per-user capture summary with image counts"""
        summary = []
        
        if self.capture_df.empty or 'User Name' not in self.capture_df.columns:
            return summary
        
        for user in self.capture_df['User Name'].unique():
            user_data = self.capture_df[self.capture_df['User Name'] == user]
            
            captures = user_data[user_data['state'] == 'capture'] if 'state' in user_data.columns else user_data
            blocks = user_data[user_data['state'] == 'block'] if 'state' in user_data.columns else pd.DataFrame()
            
            # Get sample of image IDs (first 5)
            sample_images = captures['Original image'].head(5).tolist() if 'Original image' in captures.columns else []
            
            summary.append({
                'user': user,
                'total_captures': len(captures),
                'total_blocks': len(blocks),
                'sample_image_ids': sample_images,
                'total_images': len(user_data)
            })
        
        return summary
    
    def get_policy_changes(self):
        """Get policy change history from UserAccessLog"""
        changes = []
        
        if self.access_df.empty or 'Contents' not in self.access_df.columns:
            return changes
        
        # Filter for policy changes (contains 'changed')
        policy_changes = self.access_df[self.access_df['Contents'].str.contains('changed', case=False, na=False)]
        
        if len(policy_changes) == 0:
            return changes
        
        # Get unique policy types and count
        policy_types = {}
        for _, row in policy_changes.iterrows():
            policy = row['Contents']
            if policy not in policy_types:
                policy_types[policy] = []
            policy_types[policy].append({
                'date': row.get('Date', 'N/A'),
                'user': row.get('User Name', 'Unknown'),
                'state': row.get('state', 'N/A')
            })
        
        changes = {
            'total_changes': len(policy_changes),
            'unique_policies': len(policy_types),
            'policy_details': policy_types
        }
        
        return changes

# ============================================================================
# SECTION 4: LLM + CHATBOT INTERFACE (no external vector DB)
# ============================================================================

def create_ui(analyzer, api_key):
    """Create Gradio UI"""
    
    def handle_query(query, history):
        """Process user query with streaming and conversation history"""
        history = history or []
        if not query or not query.strip():
            yield history
            return
        
        if not api_key:
            history.append({
                "role": "assistant",
                "content": "❌ Error: GROQ_API_KEY not found in environment. Please set it in .env file."
            })
            yield history
            return
        
        try:
            # Handle predefined prompts
            if query == "capture_attempts":
                findings = analyzer.detect_capture_attempts()
                response = "📸 **Screen Capture Detection**\n\n"
                if not findings:
                    response += "No capture attempts detected.\n"
                else:
                    for finding in findings:
                        response += f"**[{finding['severity']}] {finding['type']}**\n"
                        response += f"- {finding['details']}\n"
                        response += f"- *Recommendation:* {finding['recommendation']}\n\n"
                history.append({"role": "assistant", "content": response})
                yield history
                return
            
            elif query == "clipboard_analysis":
                findings = analyzer.analyze_clipboard_activity()
                response = "📋 **Clipboard Activity Analysis**\n\n"
                if not findings:
                    response += "No clipboard activity detected.\n"
                else:
                    for finding in findings:
                        severity = finding.get('severity', 'INFO')
                        response += f"**[{severity}] {finding['type']}**\n"
                        response += f"- {finding['details']}\n"
                        if 'recommendation' in finding:
                            response += f"- *Recommendation:* {finding['recommendation']}\n\n"
                history.append({"role": "assistant", "content": response})
                yield history
                return
            
            elif query == "user_sessions":
                findings = analyzer.analyze_user_sessions()
                response = "👤 **User Session Analysis**\n\n"
                if not findings:
                    response += "No user session data available.\n"
                else:
                    for finding in findings:
                        response += f"**{finding['type']}**\n"
                        response += f"- {finding['details']}\n\n"
                history.append({"role": "assistant", "content": response})
                yield history
                return
            
            elif query == "system_summary":
                summary = analyzer.generate_summary()
                response = "📊 **Watermark System Summary**\n\n"
                
                if 'total_screen_events' in summary:
                    response += "**Screen Capture Events:**\n"
                    response += f"- Total Events: {summary['total_screen_events']}\n"
                    response += f"- Successful Captures: {summary['successful_captures']}\n"
                    response += f"- Blocked Captures: {summary['blocked_captures']}\n"
                    response += f"- Block Rate: {summary['block_rate']}\n"
                    response += f"- Unique Users: {summary.get('unique_users_capturing', 0)}\n\n"
                
                if 'total_clipboard_events' in summary:
                    response += "**Clipboard Activity:**\n"
                    response += f"- Total Events: {summary['total_clipboard_events']}\n"
                    response += f"- Unique Users: {summary.get('unique_users_clipboard', 0)}\n\n"
                
                if 'total_access_events' in summary:
                    response += f"**Access Log Events:** {summary['total_access_events']}\n"
                
                history.append({"role": "assistant", "content": response})
                yield history
                return
            
            elif query == "anomaly_detection":
                anomalies = analyzer.detect_anomalies()
                response = "🔎 **Anomaly Detection**\n\n"
                if not anomalies:
                    response += "No anomalies detected.\n"
                else:
                    for anomaly in anomalies:
                        response += f"**[{anomaly['severity']}] {anomaly['type']}**\n"
                        response += f"- {anomaly['message']}\n"
                        if 'recommendation' in anomaly:
                            response += f"- *Recommendation:* {anomaly['recommendation']}\n\n"
                history.append({"role": "assistant", "content": response})
                yield history
                return
            
            # Natural language query using Groq directly with streaming
            else:
                if not GROQ_AVAILABLE or not api_key:
                    history.append({"role": "assistant", "content": "❌ Error: Groq API not available. Please set GROQ_API_KEY."})
                    yield history
                    return
                
                client = Groq(api_key=api_key)

                # Analyze question to determine what data to include
                query_lower = query.lower()
                
                # Detect question type
                is_about_policy = any(word in query_lower for word in ['policy', 'policies', 'configuration', 'config', 'setting'])
                is_about_captures = any(word in query_lower for word in ['capture', 'screenshot', 'screen', 'image', 'photo', 'picture'])
                is_about_clipboard = any(word in query_lower for word in ['clipboard', 'copy', 'paste', 'clip'])
                is_about_sessions = any(word in query_lower for word in ['session', 'logon', 'login', 'program'])
                is_about_anomalies = any(word in query_lower for word in ['anomaly', 'anomalies', 'unusual', 'suspicious', 'strange'])
                
                # Better detection for when user wants image IDs/filenames
                is_asking_image_ids = (
                    any(word in query_lower for word in ['image id', 'filename', 'file name', 'list', 'show me']) or
                    ('id' in query_lower and any(word in query_lower for word in ['image', 'picture', 'photo', 'capture', 'screenshot'])) or
                    (any(phrase in query_lower for phrase in ['what was', 'what were', 'what are', 'which']) and 
                     any(word in query_lower for word in ['image', 'picture', 'capture', 'screenshot']))
                )
                
                # Build dynamic context based on question
                context_parts = []
                
                # Always include basic summary
                summary = analyzer.generate_summary()
                context_parts.append(f"System Overview: {summary}")
                
                # Add policy changes if relevant
                if is_about_policy:
                    policy_changes = analyzer.get_policy_changes()
                    if policy_changes:
                        context_parts.append(f"\n=== POLICY CHANGES ===")
                        context_parts.append(f"Total policy changes: {policy_changes['total_changes']}")
                        context_parts.append(f"Unique policy types: {policy_changes['unique_policies']}")
                        context_parts.append(f"\nPolicy Details:")
                        for policy_name, occurrences in policy_changes['policy_details'].items():
                            context_parts.append(f"  - {policy_name} ({len(occurrences)} times)")
                            for occ in occurrences[:3]:  # Show first 3 occurrences
                                context_parts.append(f"    * Date: {occ['date']}, User: {occ['user']}")
                            if len(occurrences) > 3:
                                context_parts.append(f"    * ... and {len(occurrences) - 3} more occurrences")
                    else:
                        context_parts.append("\nNo policy changes found in the logs.")
                
                # Add screen capture data if relevant
                if is_about_captures or is_asking_image_ids:
                    capture_findings = analyzer.detect_capture_attempts()
                    context_parts.append(f"\n=== SCREEN CAPTURE ACTIVITY ===")
                    context_parts.append(f"Findings: {capture_findings}")
                    
                    # Only add detailed image IDs if specifically asking for them
                    if is_asking_image_ids and ('capture' in query_lower or 'screen' in query_lower or 'image' in query_lower):
                        image_details = analyzer.get_image_details()
                        context_parts.append(f"\nDetailed Image Information:")
                        context_parts.append(f"- Total Captured Images: {len(image_details['captured_images'])}")
                        context_parts.append(f"- Total Blocked Images: {len(image_details['blocked_images'])}")
                        
                        # Add sample of captured images
                        if image_details['captured_images']:
                            context_parts.append(f"\nSample of Captured Image IDs (first 10):")
                            for i, img in enumerate(image_details['captured_images'][:10], 1):
                                context_parts.append(f"{i}. User: {img['user']}, Image: {img['image_id']}, Date: {img['date']}")
                            if len(image_details['captured_images']) > 10:
                                context_parts.append(f"... and {len(image_details['captured_images']) - 10} more captured images")
                        
                        # Add blocked images
                        if image_details['blocked_images']:
                            context_parts.append(f"\nBlocked Image Attempts (all {len(image_details['blocked_images'])}):")
                            for i, img in enumerate(image_details['blocked_images'], 1):
                                context_parts.append(f"{i}. User: {img['user']}, Original: {img['original_image']}, Watermarked: {img['captured_image']}, Date: {img['date']}")
                
                # Add clipboard data if relevant
                if is_about_clipboard:
                    clipboard_findings = analyzer.analyze_clipboard_activity()
                    context_parts.append(f"\n=== CLIPBOARD ACTIVITY ===")
                    context_parts.append(f"Findings: {clipboard_findings}")
                
                # Add session data if relevant
                if is_about_sessions:
                    session_findings = analyzer.analyze_user_sessions()
                    context_parts.append(f"\n=== USER SESSION ACTIVITY ===")
                    context_parts.append(f"Findings: {session_findings}")
                
                # Add anomalies if relevant
                if is_about_anomalies:
                    anomalies = analyzer.detect_anomalies()
                    context_parts.append(f"\n=== DETECTED ANOMALIES ===")
                    context_parts.append(f"Anomalies: {anomalies}")
                
                # Try to enhance context with RAG if available
                if use_rag and rag_system:
                    try:
                        rag_context = rag_system.get_context_for_llm(query, k=5)
                        if rag_context:
                            context_parts.append(f"\n=== RELEVANT DATABASE RECORDS (from MariaDB) ===")
                            context_parts.append(rag_context)
                    except Exception as rag_error:
                        print(f"⚠️  RAG retrieval error: {rag_error}")
                
                context_text = "\n".join(context_parts)

                # Build the system message with context
                system_message = f"""You are an AI security analyst for a watermark and DLP (Data Leak Prevention) system.

Context from watermark logs:
{context_text}

Answer questions directly and concisely using the provided context. Be specific and factual.""".strip()

                # Build message history for the Groq API
                # Convert conversation memory to simple dict format
                messages = [{"role": "system", "content": system_message}]
                
                # Add conversation history
                for msg in conversation_memory:
                    if hasattr(msg, 'content'):
                        if msg.__class__.__name__ == 'HumanMessage':
                            messages.append({"role": "user", "content": msg.content})
                        elif msg.__class__.__name__ == 'AIMessage':
                            messages.append({"role": "assistant", "content": msg.content})
                    else:
                        messages.append(msg)
                
                # Add current query
                messages.append({"role": "user", "content": query})
                
                # Add user message to history
                history.append({"role": "user", "content": query})
                
                # Add empty assistant message for streaming
                history.append({"role": "assistant", "content": ""})
                
                # Stream the response token-by-token using Groq API
                try:
                    stream = client.chat.completions.create(
                        model="llama-3.3-70b-versatile",
                        messages=messages,
                        temperature=0.1,
                        stream=True,
                        max_tokens=2000
                    )
                    
                    for chunk in stream:
                        if chunk.choices[0].delta.content:
                            history[-1]["content"] += chunk.choices[0].delta.content
                            yield history
                    
                    # Save the complete interaction to memory
                    conversation_memory.append({"role": "user", "content": query})
                    conversation_memory.append({"role": "assistant", "content": history[-1]["content"]})
                    
                except Exception as stream_error:
                    # Fallback to non-streaming if stream fails
                    history[-1]["content"] = f"⚠️ Response:\n\n"
                    try:
                        response = client.chat.completions.create(
                            model="llama-3.3-70b-versatile",
                            messages=messages,
                            temperature=0.1,
                            stream=False,
                            max_tokens=2000
                        )
                        history[-1]["content"] += response.choices[0].message.content
                    except Exception as e:
                        history[-1]["content"] += f"Error: {str(stream_error)}"
                    
                    # Save to memory
                    conversation_memory.append({"role": "user", "content": query})
                    conversation_memory.append({"role": "assistant", "content": history[-1]["content"]})
                    yield history
        
        except Exception as e:
            error_msg = f"❌ Error: {str(e)}\n\nMake sure your Groq API key is valid."
            history.append({"role": "assistant", "content": error_msg})
            yield history
    
    # Predefined prompts
    prompts = [
        ("📸 Screen Capture Detection", "capture_attempts"),
        ("📋 Clipboard Activity", "clipboard_analysis"),
        ("👤 User Sessions", "user_sessions"),
        ("📊 System Summary", "system_summary"),
        ("🔎 Anomaly Detection", "anomaly_detection"),
    ]
    
    # Create Gradio interface
    with gr.Blocks() as demo:
        gr.Markdown("# 🛡️ Watermark Security Intelligence Chatbot")
        gr.Markdown("Analyze watermark/DLP logs, detect data exfiltration, and get actionable security insights.")
        gr.Markdown("✅ API Key loaded from environment variable (GROQ_API_KEY)")
        
        # ===== CHAT INTERFACE =====
        gr.Markdown("### Chat Interface")
        
        # Chat history display
        chatbot = gr.Chatbot(
            label="Conversation",
            height=500
        )
        
        # ===== USER INPUT SECTION =====
        with gr.Row():
            query_input = gr.Textbox(
                label="Your Question",
                placeholder="e.g., Show me all users who tried to capture screenshots",
                scale=4,
                lines=1
            )
            submit_btn = gr.Button("Ask", variant="primary", scale=1)
        
        # ===== QUICK ANALYSIS BUTTONS =====
        gr.Markdown("### Quick Analysis")
        
        with gr.Row():
            for label, q in prompts:
                def make_button_handler(query_val):
                    def button_handler(history):
                        yield from handle_query(query_val, history if history else [])
                    return button_handler
                
                gr.Button(label).click(
                    fn=make_button_handler(q),
                    inputs=[chatbot],
                    outputs=chatbot
                )
        
        # ===== SUBMIT HANDLER =====
        def submit_and_clear(query, history):
            if not query.strip():
                return history or [], ""
            for updated_history in handle_query(query, history if history else []):
                yield updated_history, ""
        
        submit_btn.click(
            fn=submit_and_clear,
            inputs=[query_input, chatbot],
            outputs=[chatbot, query_input]
        )
        
        gr.Markdown("""
        ### Example Questions:
        - "Show me all users who tried to capture screenshots"
        - "Which user has the most clipboard activity?"
        - "List all blocked capture attempts"
        - "Are there any anomalies in the data?"
        - "Show me off-hours activity"
        - "Who captured screens on 01/08/2026?"
        """)
    
    return demo

# ============================================================================
# SECTION 7: MAIN EXECUTION
# ============================================================================

def main():
    """Main execution flow"""
    
    print("🚀 Initializing Watermark Security Chatbot...")
    
    # Step 1: Load data from CSV files
    print("📊 Loading watermark/DLP data from CSV files...")
    capture_df, clip_df, access_df = load_watermark_data()
    
    # Step 2: Initialize analyzer
    print("🔍 Initializing watermark analyzer...")
    analyzer = WatermarkAnalyzer(capture_df, clip_df, access_df)
    
    # Step 3: Load API key from environment variable
    groq_api_key = os.getenv("GROQ_API_KEY")
    
    if not groq_api_key:
        print("\n❌ Error: GROQ_API_KEY not found!")
        print("Please add your API key to the .env file:")
        print("  GROQ_API_KEY=your_key_here")
        print("Get a free key at: https://console.groq.com/keys\n")
        return
    
    print("✅ Groq API key loaded from .env file")
    
    # Step 4: Initialize MariaDB and RAG (if available)
    global rag_system, use_rag
    
    if MARIADB_AVAILABLE:
        print("\n🔗 Initializing MariaDB connection and RAG system...")
        try:
            # Initialize MariaDB connection
            if initialize_mariadb_connection():
                print("✅ MariaDB connection successful")
                
                # Load data from MariaDB
                print("📥 Loading data from MariaDB (this may take a moment)...")
                mariadb_data = load_data_from_mariadb(
                    capture_limit=200,
                    clipboard_limit=200,
                    access_limit=200
                )
                
                if not mariadb_data['capture_logs'].empty or not mariadb_data['clipboard_events'].empty or not mariadb_data['user_access_logs'].empty:
                    # Skip RAG for now - embedding model download can timeout
                    # RAG will be optional feature for future enhancement
                    print("⚠️  RAG system skipped (network resource optimization)")
                    use_rag = False
                else:
                    print("⚠️  No data loaded from MariaDB, will use CSV data only")
            else:
                print("⚠️  MariaDB connection failed, will use CSV data only")
        except Exception as e:
            print(f"⚠️  Error initializing MariaDB: {str(e)}")
            print("   Falling back to CSV data only")
    else:
        print("⚠️  MariaDB/RAG modules not available, using CSV data only")
    
    # Step 5: Launch UI
    
        print("🎨 Launching interface on http://127.0.0.1:7860...")
    demo = create_ui(analyzer, groq_api_key)
    demo.launch(share=False, server_name="127.0.0.1", server_port=7860)

# Run the chatbot
if __name__ == "__main__":
    main()
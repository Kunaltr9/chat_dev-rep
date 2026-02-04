"""
Hybrid RAG System
=================
Combines semantic search (vector embeddings) with structured search
for intelligent log retrieval and analysis.
"""

import re
import logging
import pandas as pd
import numpy as np
from typing import List, Dict, Any, Optional, Tuple
from datetime import datetime, timedelta

try:
    from langchain.schema import Document
    from langchain.vectorstores import Chroma
    from langchain.embeddings import HuggingFaceEmbeddings
except ImportError:
    from langchain_core.documents import Document
    from langchain_community.vectorstores import Chroma
    try:
        from langchain_huggingface import HuggingFaceEmbeddings
    except ImportError:
        from langchain_community.embeddings import HuggingFaceEmbeddings

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class HybridRAGSystem:
    """
    Hybrid RAG system combining:
    1. Semantic search (vector similarity)
    2. Structured search (SQL filtering, regex patterns)
    3. Intent detection (user queries → structured filters)
    """

    def __init__(self, embedding_model: str = "all-MiniLM-L6-v2", persist_dir: str = "./chroma_db"):
        """
        Initialize RAG system with embeddings and vector store

        Args:
            embedding_model: HuggingFace model for embeddings
            persist_dir: Directory for persistent vector store
        """
        self.persist_dir = persist_dir
        self.embedding_model = embedding_model

        # Initialize embeddings
        try:
            self.embeddings = HuggingFaceEmbeddings(model_name=embedding_model)
            logger.info(f"✅ Embeddings initialized: {embedding_model}")
        except Exception as e:
            logger.error(f"❌ Error initializing embeddings: {str(e)}")
            self.embeddings = None

        self.vectorstore = None
        self.documents = []

    def create_documents(
        self,
        capture_logs: pd.DataFrame,
        clipboard_events: pd.DataFrame,
        user_access_logs: pd.DataFrame
    ) -> List[Document]:
        """
        Convert DataFrames to Document objects with rich metadata

        Returns list of LangChain Document objects
        """
        documents = []

        # Process capture logs
        if not capture_logs.empty:
            for idx, row in capture_logs.iterrows():
                content = f"""
Screen Capture Log #{idx}
Time: {row.get('TransactTime', 'Unknown')}
Process: {row.get('ProcessName', 'Unknown')}
User: {row.get('AccountID', 'Unknown')}
Hostname: {row.get('HostName', 'Unknown')}
IP: {row.get('IPAddress', 'Unknown')}
Block Type: {row.get('BlockType', 'Unknown')}
Source File: {row.get('SourceFile', 'Unknown')}
                """
                doc = Document(
                    page_content=content.strip(),
                    metadata={
                        "type": "screen_capture",
                        "process": row.get("ProcessName", ""),
                        "user": row.get("AccountID", ""),
                        "timestamp": str(row.get("TransactTime", "")),
                        "source": "tb_log_scapture"
                    }
                )
                documents.append(doc)

        # Process clipboard events
        if not clipboard_events.empty:
            for idx, row in clipboard_events.iterrows():
                content = f"""
Clipboard Event #{idx}
Time: {row.get('TransactTime', 'Unknown')}
Process: {row.get('ProcessName', 'Unknown')}
Content Preview: {str(row.get('ClipContent', 'N/A'))[:100]}
User: {row.get('AccountID', 'Unknown')}
Hostname: {row.get('HostName', 'Unknown')}
IP: {row.get('IPAddress', 'Unknown')}
                """
                doc = Document(
                    page_content=content.strip(),
                    metadata={
                        "type": "clipboard",
                        "process": row.get("ProcessName", ""),
                        "user": row.get("AccountID", ""),
                        "timestamp": str(row.get("TransactTime", "")),
                        "source": "tb_log_clip"
                    }
                )
                documents.append(doc)

        # Process user access logs
        if not user_access_logs.empty:
            for idx, row in user_access_logs.iterrows():
                content = f"""
User Access Log #{idx}
Time: {row.get('TransactTime', 'Unknown')}
User: {row.get('AccountID', 'Unknown')}
Action: {row.get('ActionType', 'Unknown')}
Hostname: {row.get('HostName', 'Unknown')}
IP Address: {row.get('IPAddress', 'Unknown')}
Remote IP: {row.get('RemoteIP', 'Unknown')}
Policy: {row.get('PolicyName', 'Unknown')}
                """
                doc = Document(
                    page_content=content.strip(),
                    metadata={
                        "type": "user_access",
                        "user": row.get("AccountID", ""),
                        "action": row.get("ActionType", ""),
                        "policy": row.get("PolicyName", ""),
                        "timestamp": str(row.get("TransactTime", "")),
                        "ip": row.get("IPAddress", ""),
                        "source": "tb_user_access"
                    }
                )
                documents.append(doc)

        self.documents = documents
        logger.info(f"✅ Created {len(documents)} documents from log data")
        return documents

    def build_vectorstore(self) -> bool:
        """
        Build ChromaDB vector store from documents

        Returns True if successful, False otherwise
        """
        if not self.documents:
            logger.error("❌ No documents to build vector store. Call create_documents() first.")
            return False

        if not self.embeddings:
            logger.error("❌ Embeddings not initialized.")
            return False

        try:
            self.vectorstore = Chroma.from_documents(
                documents=self.documents,
                embedding=self.embeddings,
                persist_directory=self.persist_dir
            )
            logger.info(f"✅ Vector store built with {len(self.documents)} documents")
            return True
        except Exception as e:
            logger.error(f"❌ Error building vector store: {str(e)}")
            return False

    def _detect_query_intent(self, query: str) -> Dict[str, Any]:
        """
        Detect intent from user query using regex patterns and keywords

        Returns dict with detected intents and extracted values
        """
        query_lower = query.lower()
        intent = {
            "about_user": False,
            "about_time": False,
            "about_count": False,
            "about_captures": False,
            "about_clipboard": False,
            "about_access": False,
            "about_anomaly": False,
            "about_blocked": False,
            "user_name": None,
            "time_range": None,
            "count_value": None,
        }

        # Detect user-related queries
        user_patterns = [
            r"user\s+(?P<user>\w+)",
            r"account\s+(?P<user>\w+)",
            r"who\s+(?P<user>\w+)",
            r"from\s+(?P<user>\w+)",
        ]
        for pattern in user_patterns:
            match = re.search(pattern, query_lower)
            if match:
                intent["about_user"] = True
                intent["user_name"] = match.group("user")
                break

        # Detect time-related queries
        if any(word in query_lower for word in ["today", "yesterday", "week", "month", "recent", "last", "past"]):
            intent["about_time"] = True
            if "today" in query_lower:
                intent["time_range"] = "today"
            elif "yesterday" in query_lower:
                intent["time_range"] = "yesterday"
            elif "week" in query_lower or "7 days" in query_lower:
                intent["time_range"] = "7days"
            elif "month" in query_lower or "30 days" in query_lower:
                intent["time_range"] = "30days"

        # Detect count/statistics queries
        count_pattern = r"how many|count|total|number of"
        if re.search(count_pattern, query_lower):
            intent["about_count"] = True

        # Detect log type queries
        if any(word in query_lower for word in ["capture", "screen", "screenshot"]):
            intent["about_captures"] = True
        if any(word in query_lower for word in ["clipboard", "copy", "paste"]):
            intent["about_clipboard"] = True
        if any(word in query_lower for word in ["access", "login", "authentication", "session"]):
            intent["about_access"] = True

        # Detect anomaly/suspicious queries
        if any(word in query_lower for word in ["anomaly", "suspicious", "unusual", "weird", "blocked", "denied"]):
            intent["about_anomaly"] = True

        return intent

    def _structured_filter(
        self,
        documents: List[Document],
        intent: Dict[str, Any]
    ) -> List[Document]:
        """
        Filter documents based on detected intent using metadata

        Returns filtered list of documents
        """
        filtered = documents

        # Filter by user
        if intent["about_user"] and intent["user_name"]:
            user_pattern = re.compile(intent["user_name"], re.IGNORECASE)
            filtered = [
                doc for doc in filtered
                if user_pattern.search(doc.metadata.get("user", ""))
            ]

        # Filter by log type
        if intent["about_captures"]:
            filtered = [doc for doc in filtered if doc.metadata.get("type") == "screen_capture"]
        if intent["about_clipboard"]:
            filtered = [doc for doc in filtered if doc.metadata.get("type") == "clipboard"]
        if intent["about_access"]:
            filtered = [doc for doc in filtered if doc.metadata.get("type") == "user_access"]

        # Filter by time range
        if intent["about_time"] and intent["time_range"]:
            # Parse timestamps and filter (simplified - real implementation would parse dates)
            pass

        return filtered

    def semantic_search(
        self,
        query: str,
        k: int = 5
    ) -> List[Tuple[Document, float]]:
        """
        Search vector store by semantic similarity

        Returns list of (Document, similarity_score) tuples
        """
        if not self.vectorstore:
            logger.warning("⚠️  Vector store not initialized")
            return []

        try:
            results = self.vectorstore.similarity_search_with_score(query, k=k)
            logger.info(f"🔍 Semantic search found {len(results)} results")
            return results
        except Exception as e:
            logger.error(f"❌ Error in semantic search: {str(e)}")
            return []

    def hybrid_search(
        self,
        query: str,
        k: int = 5
    ) -> Dict[str, Any]:
        """
        Hybrid search combining semantic + structured retrieval

        Returns dict with:
        - semantic_results: Vector similarity results
        - structured_results: Intent-based filtered results
        - combined_results: Merged and ranked results
        - search_metadata: Info about search process
        """
        logger.info(f"🔄 Starting hybrid search: '{query}'")

        # Step 1: Detect intent
        intent = self._detect_query_intent(query)
        logger.info(f"  📋 Detected intents: {[k for k, v in intent.items() if v and not k.endswith('_name') and not k.endswith('_value')]}")

        # Step 2: Semantic search
        semantic_results = self.semantic_search(query, k=k)
        semantic_docs = [doc for doc, score in semantic_results]

        # Step 3: Structured search
        structured_results = self._structured_filter(semantic_docs, intent)
        logger.info(f"  📊 Structured filtering: {len(semantic_docs)} → {len(structured_results)} documents")

        # Step 4: Combine and rank
        combined = {}
        for i, (doc, score) in enumerate(semantic_results):
            combined[doc.page_content] = {
                "document": doc,
                "semantic_score": float(score),
                "in_structured": doc in structured_results,
                "rank": i + 1
            }

        # Boost rank for structured matches
        final_results = sorted(
            combined.values(),
            key=lambda x: (
                x["in_structured"],  # Structured matches first
                -x["semantic_score"]  # Then by similarity score
            ),
            reverse=True
        )[:k]

        return {
            "semantic_results": len(semantic_results),
            "structured_results": len(structured_results),
            "combined_results": final_results,
            "search_metadata": {
                "intent": intent,
                "query": query,
                "timestamp": datetime.now().isoformat()
            }
        }

    def get_context_for_llm(
        self,
        query: str,
        k: int = 5
    ) -> str:
        """
        Format search results as context string for LLM

        Returns formatted context with relevant document excerpts
        """
        search_result = self.hybrid_search(query, k=k)
        combined_results = search_result["combined_results"]

        if not combined_results:
            return "No relevant context found in database."

        context_lines = [
            f"Found {len(combined_results)} relevant log entries:\n"
        ]

        for i, result in enumerate(combined_results, 1):
            doc = result["document"]
            score = result["semantic_score"]
            context_lines.append(f"\n[Result {i}] (Similarity: {score:.2f})")
            context_lines.append(f"Source: {doc.metadata.get('source', 'Unknown')}")
            context_lines.append(f"Type: {doc.metadata.get('type', 'Unknown')}")
            context_lines.append(f"Content:\n{doc.page_content}\n")

        return "\n".join(context_lines)

    def update_documents(
        self,
        capture_logs: pd.DataFrame,
        clipboard_events: pd.DataFrame,
        user_access_logs: pd.DataFrame
    ) -> bool:
        """
        Update RAG system with new data

        Returns True if successful
        """
        logger.info("🔄 Updating RAG system with new data...")
        self.create_documents(capture_logs, clipboard_events, user_access_logs)
        return self.build_vectorstore()

"""
Database Configuration and Integration
=====================================
Handles MariaDB connection and data retrieval via MCP server.
"""

import os
import logging
import requests
import pandas as pd
from typing import Optional, List, Dict, Any
from datetime import datetime
import mysql.connector
from mysql.connector import Error as MySQLError

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Database configuration from environment
MARIADB_CONFIG = {
    "host": os.getenv("MARIADB_HOST", "127.0.0.1"),
    "port": int(os.getenv("MARIADB_PORT", 3306)),
    "user": os.getenv("MARIADB_USER", "root"),
    "password": os.getenv("MARIADB_PASSWORD", "xSecuritasSWM"),
    "database": os.getenv("MARIADB_DATABASE", "xseagent"),
}

MCP_SERVER_URL = os.getenv("MCP_SERVER_URL", "http://localhost:8765")

# Direct DB connection globals
_db_connection: Optional[mysql.connector.MySQLConnection] = None
DIRECT_DB = True  # Prefer direct connection; fall back to MCP if needed

# Table definitions
TABLES = {
    "capture_logs": "tb_log_scapture",
    "clipboard_events": "tb_log_clip",
    "user_access_logs": "tb_user_access",
    "account_info": "tb_account_info",
    "user_master": "tb_user",
    "policy_master": "tb_policy",
    "system_logs": "tb_syslog",
    "installed_agents": "tb_installed",
}


class MCP_Client:
    """Client for communicating with MCP server"""

    def __init__(self, server_url: str = MCP_SERVER_URL):
        self.server_url = server_url
        self.session = requests.Session()

    def configure_database(self) -> bool:
        """Configure database connection on MCP server"""
        try:
            response = self.session.post(
                f"{self.server_url}/configure_database",
                json=MARIADB_CONFIG,
                timeout=10
            )
            if response.status_code == 200:
                logger.info("✅ Database configured successfully on MCP server")
                return True
            else:
                logger.error(f"❌ Failed to configure database: {response.text}")
                return False
        except Exception as e:
            logger.error(f"❌ Error configuring database: {str(e)}")
            return False

    def test_connection(self) -> bool:
        """Test database connection via MCP server"""
        try:
            response = self.session.get(
                f"{self.server_url}/test_connection",
                timeout=10
            )
            if response.status_code == 200:
                logger.info("✅ Database connection successful")
                return True
            else:
                logger.error(f"❌ Connection failed: {response.text}")
                return False
        except Exception as e:
            logger.error(f"❌ Error testing connection: {str(e)}")
            return False

    def execute_query(self, sql_query: str, params: Optional[List] = None) -> Optional[List[Dict]]:
        """Execute SQL query via MCP server"""
        try:
            payload = {
                "sql_query": sql_query,
                "params": params or []
            }
            response = self.session.post(
                f"{self.server_url}/execute_query",
                json=payload,
                timeout=30
            )
            if response.status_code == 200:
                return response.json().get("results", [])
            else:
                logger.error(f"❌ Query execution failed: {response.text}")
                return None
        except Exception as e:
            logger.error(f"❌ Error executing query: {str(e)}")
            return None

    def fetch_capture_logs(self, limit: int = 100, where_clause: str = "") -> Optional[pd.DataFrame]:
        """Fetch screen capture logs"""
        try:
            query = f"""
            SELECT * FROM {TABLES['capture_logs']}
            {where_clause}
            ORDER BY id DESC
            LIMIT ?
            """
            results = self.execute_query(query, [limit])
            if results:
                return pd.DataFrame(results)
            return pd.DataFrame()
        except Exception as e:
            logger.error(f"❌ Error fetching capture logs: {str(e)}")
            return pd.DataFrame()

    def fetch_clipboard_events(self, limit: int = 100, where_clause: str = "") -> Optional[pd.DataFrame]:
        """Fetch clipboard events"""
        try:
            query = f"""
            SELECT * FROM {TABLES['clipboard_events']}
            {where_clause}
            ORDER BY id DESC
            LIMIT ?
            """
            results = self.execute_query(query, [limit])
            if results:
                return pd.DataFrame(results)
            return pd.DataFrame()
        except Exception as e:
            logger.error(f"❌ Error fetching clipboard events: {str(e)}")
            return pd.DataFrame()

    def fetch_user_access_logs(self, limit: int = 100, where_clause: str = "") -> Optional[pd.DataFrame]:
        """Fetch user access logs"""
        try:
            query = f"""
            SELECT * FROM {TABLES['user_access_logs']}
            {where_clause}
            ORDER BY id DESC
            LIMIT ?
            """
            results = self.execute_query(query, [limit])
            if results:
                return pd.DataFrame(results)
            return pd.DataFrame()
        except Exception as e:
            logger.error(f"❌ Error fetching user access logs: {str(e)}")
            return pd.DataFrame()

    def get_table_schema(self, table_name: str) -> Optional[Dict]:
        """Get table schema/structure"""
        try:
            response = self.session.post(
                f"{self.server_url}/get_table_schema",
                json={"table_name": table_name},
                timeout=10
            )
            if response.status_code == 200:
                return response.json()
            return None
        except Exception as e:
            logger.error(f"❌ Error getting table schema: {str(e)}")
            return None

    def get_database_stats(self) -> Optional[Dict]:
        """Get database statistics"""
        try:
            response = self.session.get(
                f"{self.server_url}/get_database_stats",
                timeout=10
            )
            if response.status_code == 200:
                return response.json()
            return None
        except Exception as e:
            logger.error(f"❌ Error getting database stats: {str(e)}")
            return None


def _get_db_cursor():
    global _db_connection
    if _db_connection is None:
        try:
            _db_connection = mysql.connector.connect(
                host=MARIADB_CONFIG["host"],
                port=MARIADB_CONFIG["port"],
                user=MARIADB_CONFIG["user"],
                password=MARIADB_CONFIG["password"],
                database=MARIADB_CONFIG["database"],
                charset="utf8mb4"
            )
        except MySQLError as e:
            logger.error(f"❌ Direct DB connection error: {e}")
            return None
    try:
        return _db_connection.cursor(dictionary=True)
    except MySQLError as e:
        logger.error(f"❌ Cursor error: {e}")
        return None


def execute_query(sql_query: str, params: Optional[List] = None) -> Optional[List[Dict]]:
    """Unified query execution: direct DB preferred, MCP fallback"""
    global DIRECT_DB
    if DIRECT_DB:
        cursor = _get_db_cursor()
        if not cursor:
            logger.error("❌ No DB cursor available")
            return None
        try:
            if params:
                cursor.execute(sql_query, params)
            else:
                cursor.execute(sql_query)
            if sql_query.strip().upper().startswith("SELECT"):
                return cursor.fetchall()
            else:
                _db_connection.commit()
                return []
        except MySQLError as e:
            logger.error(f"❌ Query failed: {e}")
            return None
        finally:
            try:
                cursor.close()
            except Exception:
                pass
    else:
        # MCP fallback
        client = MCP_Client(MCP_SERVER_URL)
        return client.execute_query(sql_query, params)


# Global MCP client instance (still available if needed)
mcp_client = MCP_Client()


def initialize_mariadb_connection() -> bool:
    """Initialize connection to MariaDB (direct preferred)"""
    global DIRECT_DB, _db_connection
    logger.info("🔄 Initializing MariaDB connection (direct)...")
    try:
        _db_connection = mysql.connector.connect(
            host=MARIADB_CONFIG["host"],
            port=MARIADB_CONFIG["port"],
            user=MARIADB_CONFIG["user"],
            password=MARIADB_CONFIG["password"],
            database=MARIADB_CONFIG["database"],
            charset="utf8mb4"
        )
        DIRECT_DB = True
        logger.info("✅ Direct MariaDB connection successful")
        return True
    except MySQLError as e:
        logger.error(f"❌ Direct connection failed: {e}")
        logger.info("🔁 Falling back to MCP server (if available)")
        DIRECT_DB = False
        # Attempt MCP server configuration
        if mcp_client.configure_database() and mcp_client.test_connection():
            logger.info("✅ MCP-based MariaDB connection initialized")
            return True
        logger.error("❌ MCP connection failed")
        return False


def _drop_empty_rows(df: pd.DataFrame) -> pd.DataFrame:
    """Remove rows that are entirely empty or blank strings."""
    if df.empty:
        return df

    # Normalize blank strings to NA then drop rows that are all NA
    cleaned = df.replace(r"^\s*$", pd.NA, regex=True)
    cleaned = cleaned.dropna(how="all")
    return cleaned


def load_data_from_mariadb(
    capture_limit: int = 500,
    clipboard_limit: int = 500,
    access_limit: int = 500
) -> Dict[str, pd.DataFrame]:
    """
    Load all relevant data from MariaDB
    Returns dictionary with DataFrames: capture_logs, clipboard_events, user_access_logs
    """
    logger.info("📊 Loading data from MariaDB...")
    
    data = {}
    # Direct SQL using provided table names
    try:
        res = execute_query(f"SELECT * FROM {TABLES['capture_logs']} ORDER BY TransactTime DESC LIMIT {capture_limit}")
        df = pd.DataFrame(res) if res else pd.DataFrame()
        before = len(df)
        df = _drop_empty_rows(df)
        if before and before != len(df):
            logger.info(f"  🧹 capture_logs: removed {before - len(df)} empty rows")
        data["capture_logs"] = df
    except Exception as e:
        logger.error(f"capture_logs query error: {e}")
        data["capture_logs"] = pd.DataFrame()
    try:
        res = execute_query(f"SELECT * FROM {TABLES['clipboard_events']} ORDER BY TransactTime DESC LIMIT {clipboard_limit}")
        df = pd.DataFrame(res) if res else pd.DataFrame()
        before = len(df)
        df = _drop_empty_rows(df)
        if before and before != len(df):
            logger.info(f"  🧹 clipboard_events: removed {before - len(df)} empty rows")
        data["clipboard_events"] = df
    except Exception as e:
        logger.error(f"clipboard_events query error: {e}")
        data["clipboard_events"] = pd.DataFrame()
    try:
        res = execute_query(f"SELECT * FROM {TABLES['user_access_logs']} ORDER BY TransactTime DESC LIMIT {access_limit}")
        df = pd.DataFrame(res) if res else pd.DataFrame()
        before = len(df)
        df = _drop_empty_rows(df)
        if before and before != len(df):
            logger.info(f"  🧹 user_access_logs: removed {before - len(df)} empty rows")
        data["user_access_logs"] = df
    except Exception as e:
        logger.error(f"user_access_logs query error: {e}")
        data["user_access_logs"] = pd.DataFrame()

    for table_name, df in data.items():
        logger.info(f"  📄 {table_name}: {len(df)} records loaded")

    return data


def fetch_account_info(account_id: Optional[int] = None) -> pd.DataFrame:
    """Fetch account information"""
    query = f"SELECT * FROM {TABLES['account_info']}"
    if account_id:
        query += f" WHERE account_id = ?"
        results = execute_query(query, [account_id])
    else:
        query += " LIMIT 100"
        results = execute_query(query)
    
    return pd.DataFrame(results) if results else pd.DataFrame()


def fetch_user_info(user_id: Optional[int] = None) -> pd.DataFrame:
    """Fetch user information"""
    query = f"SELECT * FROM {TABLES['user_master']}"
    if user_id:
        query += f" WHERE user_id = ?"
        results = mcp_client.execute_query(query, [user_id])
    else:
        query += " LIMIT 100"
        results = mcp_client.execute_query(query)
    
    return pd.DataFrame(results) if results else pd.DataFrame()


def fetch_policies() -> pd.DataFrame:
    """Fetch policy master data"""
    query = f"SELECT * FROM {TABLES['policy_master']} LIMIT 100"
    results = execute_query(query)
    return pd.DataFrame(results) if results else pd.DataFrame()


def search_logs_by_date(
    table_name: str,
    start_date: datetime,
    end_date: datetime,
    limit: int = 100
) -> pd.DataFrame:
    """Search logs within a date range"""
    query = f"""
    SELECT * FROM {table_name}
    WHERE created_date BETWEEN ? AND ?
    ORDER BY created_date DESC
    LIMIT ?
    """
    results = execute_query(query, [start_date, end_date, limit])
    return pd.DataFrame(results) if results else pd.DataFrame()


def get_database_summary() -> Dict[str, Any]:
    """Get summary statistics of database"""
    stats = None
    # Attempt stats via direct INFORMATION_SCHEMA
    try:
        res = execute_query(
            """
            SELECT 
                TABLE_NAME, 
                TABLE_ROWS, 
                DATA_LENGTH,
                INDEX_LENGTH
            FROM INFORMATION_SCHEMA.TABLES 
            WHERE TABLE_SCHEMA = %s
            """,
            [MARIADB_CONFIG["database"]]
        )
        if res is not None:
            stats = {
                "database": MARIADB_CONFIG["database"],
                "table_count": len(res),
                "tables": res
            }
    except Exception as e:
        logger.error(f"database stats error: {e}")
    
    if stats:
        logger.info("📊 Database Summary:")
        logger.info(f"  Tables: {stats.get('table_count', 'N/A')}")
        logger.info(f"  Size: {stats.get('database_size', 'N/A')}")
    return stats or {}

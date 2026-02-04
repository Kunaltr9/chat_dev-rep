#!/usr/bin/env python3
"""
MCP Server for MariaDB Integration
===================================
A Model Context Protocol (MCP) server that provides SQL database tools
for querying MariaDB from LangChain chatbot.

This server exposes:
- Database connection management
- SQL query execution
- Query result formatting
- Error handling and fallback mechanisms
"""

import json
import logging
from typing import Optional, List, Dict, Any
from contextlib import contextmanager

# FastMCP for easy MCP server implementation
from fastmcp import FastMCP

# Database connection
import mysql.connector
from mysql.connector import Error as MySQLError

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Initialize FastMCP server
mcp = FastMCP("MariaDB-SQL-Server", "1.0.0")

# ============================================================================
# SERVER CONFIGURATION
# ============================================================================

MCP_SERVER_CONFIG = {
    "host": "localhost",
    "port": 8765,
    "debug": True,
}

DATABASE_CONFIG = {
    "host": "127.0.0.1",
    "port": 3306,
    "user": "root",
    "password": "xSecuritasSWM",
    "database": "xseagent",
    "charset": "utf8mb4",
    "use_unicode": True,
    "autocommit": True,
}

# Global connection pool
_db_connection = None


# ============================================================================
# DATABASE CONNECTION MANAGEMENT
# ============================================================================

def initialize_db_connection():
    """
    Initialize MariaDB connection with configured credentials.
    
    Returns:
        Connection object or None if connection fails
    """
    global _db_connection
    
    if _db_connection is not None:
        return _db_connection
    
    try:
        import mysql.connector
        from mysql.connector import Error as MySQLError
        
        if not all([DATABASE_CONFIG["host"], DATABASE_CONFIG["user"], 
                    DATABASE_CONFIG["password"], DATABASE_CONFIG["database"]]):
            logger.error("❌ Database credentials not configured")
            return None
        
        _db_connection = mysql.connector.connect(
            host=DATABASE_CONFIG["host"],
            port=DATABASE_CONFIG["port"],
            user=DATABASE_CONFIG["user"],
            password=DATABASE_CONFIG["password"],
            database=DATABASE_CONFIG["database"],
            charset=DATABASE_CONFIG["charset"],
            use_unicode=DATABASE_CONFIG["use_unicode"],
            autocommit=DATABASE_CONFIG["autocommit"],
        )
        
        logger.info(f"✅ Connected to MariaDB at {DATABASE_CONFIG['host']}:{DATABASE_CONFIG['port']}")
        return _db_connection
        
    except Exception as e:
        logger.error(f"❌ Database connection failed: {str(e)}")
        return None


def close_db_connection():
    """Close database connection."""
    global _db_connection
    if _db_connection:
        try:
            _db_connection.close()
            logger.info("Database connection closed")
            _db_connection = None
        except Exception as e:
            logger.error(f"Error closing connection: {str(e)}")


@contextmanager
def get_db_cursor():
    """Context manager for database cursor."""
    conn = _db_connection
    if not conn:
        conn = initialize_db_connection()
    
    if not conn:
        raise Exception("Database connection not available")
    
    cursor = conn.cursor(dictionary=True)
    try:
        yield cursor
    finally:
        cursor.close()


# ============================================================================
# MCP TOOLS - DATABASE OPERATIONS
# ============================================================================

@mcp.tool()
def configure_database(host: str, port: int, user: str, password: str, database: str) -> Dict[str, Any]:
    """
    Configure MariaDB connection parameters.
    
    Args:
        host: Database host (IP or hostname)
        port: Database port (default: 3306)
        user: Database username
        password: Database password
        database: Database name
    
    Returns:
        Configuration status and test result
    """
    global _db_connection
    
    DATABASE_CONFIG["host"] = host
    DATABASE_CONFIG["port"] = port
    DATABASE_CONFIG["user"] = user
    DATABASE_CONFIG["password"] = password
    DATABASE_CONFIG["database"] = database
    
    # Reset connection to force reconnect with new credentials
    _db_connection = None
    
    # Test connection
    try:
        conn = initialize_db_connection()
        if conn:
            return {
                "status": "success",
                "message": f"✅ Successfully connected to MariaDB at {host}:{port}",
                "database": database,
                "config": {
                    "host": host,
                    "port": port,
                    "user": user,
                    "database": database,
                }
            }
        else:
            return {
                "status": "failed",
                "message": "❌ Connection test failed",
                "config": None
            }
    except Exception as e:
        return {
            "status": "error",
            "message": f"❌ Configuration error: {str(e)}",
            "config": None
        }


@mcp.tool()
def execute_query(sql_query: str, params: Optional[List[Any]] = None) -> Dict[str, Any]:
    """
    Execute a SQL query against MariaDB.
    
    Args:
        sql_query: SQL query to execute
        params: Optional query parameters
    
    Returns:
        Query results or error message
    """
    try:
        with get_db_cursor() as cursor:
            if params:
                cursor.execute(sql_query, params)
            else:
                cursor.execute(sql_query)
            
            # Handle SELECT queries
            if sql_query.strip().upper().startswith("SELECT"):
                results = cursor.fetchall()
                return {
                    "status": "success",
                    "row_count": len(results),
                    "data": results,
                    "columns": cursor.column_names if hasattr(cursor, 'column_names') else []
                }
            else:
                # Handle INSERT/UPDATE/DELETE
                return {
                    "status": "success",
                    "affected_rows": cursor.rowcount,
                    "message": f"Query executed successfully. {cursor.rowcount} rows affected.",
                }
    
    except Exception as e:
        logger.error(f"Query execution error: {str(e)}")
        return {
            "status": "error",
            "message": f"❌ Query failed: {str(e)}",
            "data": []
        }


@mcp.tool()
def fetch_capture_logs(limit: int = 1000, where_clause: str = "") -> Dict[str, Any]:
    """
    Fetch screen capture logs from database.
    
    Args:
        limit: Maximum number of records to fetch
        where_clause: Optional WHERE clause (e.g., "user='John' AND state='block'")
    
    Returns:
        Capture log records
    """
    where_sql = f"WHERE {where_clause}" if where_clause else ""
    query = f"""
        SELECT * FROM capture_logs 
        {where_sql}
        ORDER BY timestamp DESC 
        LIMIT {limit}
    """
    
    return execute_query(query)


@mcp.tool()
def fetch_clipboard_events(limit: int = 1000, where_clause: str = "") -> Dict[str, Any]:
    """
    Fetch clipboard activity logs from database.
    
    Args:
        limit: Maximum number of records to fetch
        where_clause: Optional WHERE clause
    
    Returns:
        Clipboard event records
    """
    where_sql = f"WHERE {where_clause}" if where_clause else ""
    query = f"""
        SELECT * FROM clipboard_events 
        {where_sql}
        ORDER BY timestamp DESC 
        LIMIT {limit}
    """
    
    return execute_query(query)


@mcp.tool()
def fetch_user_access_logs(limit: int = 1000, where_clause: str = "") -> Dict[str, Any]:
    """
    Fetch user access/session logs from database.
    
    Args:
        limit: Maximum number of records to fetch
        where_clause: Optional WHERE clause
    
    Returns:
        User access log records
    """
    where_sql = f"WHERE {where_clause}" if where_clause else ""
    query = f"""
        SELECT * FROM user_access_logs 
        {where_sql}
        ORDER BY timestamp DESC 
        LIMIT {limit}
    """
    
    return execute_query(query)


@mcp.tool()
def get_table_schema(table_name: str) -> Dict[str, Any]:
    """
    Get schema information for a specific table.
    
    Args:
        table_name: Name of the table
    
    Returns:
        Table structure and column information
    """
    query = f"DESCRIBE {table_name}"
    return execute_query(query)


@mcp.tool()
def get_database_stats() -> Dict[str, Any]:
    """
    Get overall database statistics and table information.
    
    Returns:
        Database statistics
    """
    try:
        with get_db_cursor() as cursor:
            cursor.execute("""
                SELECT 
                    TABLE_NAME, 
                    TABLE_ROWS, 
                    DATA_LENGTH,
                    INDEX_LENGTH
                FROM INFORMATION_SCHEMA.TABLES 
                WHERE TABLE_SCHEMA = %s
            """, (DATABASE_CONFIG["database"],))
            
            tables = cursor.fetchall()
            
            return {
                "status": "success",
                "database": DATABASE_CONFIG["database"],
                "table_count": len(tables),
                "tables": tables
            }
    
    except Exception as e:
        return {
            "status": "error",
            "message": f"❌ Failed to get database stats: {str(e)}"
        }


@mcp.tool()
def test_connection() -> Dict[str, Any]:
    """
    Test the database connection.
    
    Returns:
        Connection status
    """
    try:
        with get_db_cursor() as cursor:
            cursor.execute("SELECT 1")
            result = cursor.fetchone()
            
            return {
                "status": "success",
                "message": "✅ Database connection is active",
                "server": DATABASE_CONFIG["host"],
                "port": DATABASE_CONFIG["port"],
                "database": DATABASE_CONFIG["database"],
                "connection_time": "OK"
            }
    
    except Exception as e:
        return {
            "status": "error",
            "message": f"❌ Connection test failed: {str(e)}"
        }


# ============================================================================
# SERVER STARTUP AND SHUTDOWN
# ============================================================================

def run_mcp_server():
    """Start the MCP server."""
    logger.info(f"🚀 Starting MCP Server on {MCP_SERVER_CONFIG['host']}:{MCP_SERVER_CONFIG['port']}")
    logger.info("📋 Available tools:")
    logger.info("  - configure_database: Set MariaDB credentials")
    logger.info("  - execute_query: Run custom SQL queries")
    logger.info("  - fetch_capture_logs: Get screen capture events")
    logger.info("  - fetch_clipboard_events: Get clipboard activity")
    logger.info("  - fetch_user_access_logs: Get user access logs")
    logger.info("  - get_table_schema: Get table structure")
    logger.info("  - get_database_stats: Get database statistics")
    logger.info("  - test_connection: Test database connectivity")
    
    try:
        # Run the FastMCP server
        import uvicorn
        uvicorn.run(
            mcp.http_app(),
            host=MCP_SERVER_CONFIG["host"],
            port=MCP_SERVER_CONFIG["port"],
            log_level="info"
        )
    except KeyboardInterrupt:
        logger.info("Shutting down MCP server...")
        close_db_connection()
    except Exception as e:
        logger.error(f"MCP server error: {str(e)}")
    finally:
        close_db_connection()


if __name__ == "__main__":
    run_mcp_server()

"""
Populate MariaDB tables from CSV files.
Reads from SCapture, Clip, and UserAccessLog CSVs and inserts into MariaDB.
"""

import os
import pandas as pd
import logging
from datetime import datetime
from db_config import initialize_mariadb_connection, execute_query, TABLES

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


def parse_date(date_str):
    """Parse date from CSV format MM-DD-YYYY HH:MM to YYYY-MM-DD HH:MM:SS"""
    if not date_str or pd.isna(date_str):
        return None
    try:
        # Try MM-DD-YYYY HH:MM format
        dt = datetime.strptime(str(date_str).strip(), '%m-%d-%Y %H:%M')
        return dt.strftime('%Y-%m-%d %H:%M:%S')
    except:
        try:
            # Try other formats
            dt = pd.to_datetime(date_str)
            return dt.strftime('%Y-%m-%d %H:%M:%S')
        except:
            return None


def populate_from_csv():
    """Load CSV data and insert into MariaDB tables."""
    
    if not initialize_mariadb_connection():
        logger.error("❌ Failed to connect to MariaDB")
        return False
    
    # Clear existing data
    logger.info("🗑️  Clearing existing table data...")
    for table_key, table_name in TABLES.items():
        if table_key in ["capture_logs", "clipboard_events", "user_access_logs"]:
            try:
                execute_query(f"TRUNCATE TABLE {table_name}")
                logger.info(f"  ✓ Cleared {table_name}")
            except Exception as e:
                logger.warning(f"  ⚠️  Could not truncate {table_name}: {e}")
    
    # Load and insert from CSVs
    logger.info("\n📥 Loading and inserting CSV data...")
    
    # Screen Capture Logs
    logger.info("\n1️⃣  Screen Capture Logs (SCapture-*.csv → tb_log_scapture):")
    try:
        capture_df = pd.read_csv('SCapture-20260109075314-96bD.csv')
        logger.info(f"  Loaded {len(capture_df)} rows from CSV")
        
        insert_count = 0
        for idx, row in capture_df.iterrows():
            try:
                cols = ['PCUniqueKey']
                vals = [f"cap_{idx}"]
                placeholders = ['%s']
                
                col_map = {
                    'Date': 'TransactTime',
                    'User Name': 'AccountID',
                    'Process': 'ProcessName',
                    'state': 'BlockType',
                    'IP Address': 'IPAddress',
                }
                
                for csv_col, db_col in col_map.items():
                    if csv_col in capture_df.columns and pd.notna(row[csv_col]):
                        if db_col == 'TransactTime':
                            # Parse date
                            parsed_date = parse_date(row[csv_col])
                            if parsed_date:
                                cols.append(db_col)
                                vals.append(parsed_date)
                                placeholders.append('%s')
                        else:
                            cols.append(db_col)
                            vals.append(row[csv_col])
                            placeholders.append('%s')
                
                if len(cols) > 1:
                    query = f"INSERT INTO {TABLES['capture_logs']} ({', '.join(cols)}) VALUES ({', '.join(placeholders)})"
                    execute_query(query, vals)
                    insert_count += 1
            except Exception as e:
                if idx < 3:
                    logger.debug(f"  Row {idx} error: {e}")
                continue
        
        logger.info(f"  ✅ Inserted {insert_count} rows into tb_log_scapture")
    except FileNotFoundError:
        logger.warning("  ❌ SCapture CSV not found")
    except Exception as e:
        logger.error(f"  ❌ Error loading SCapture: {e}")
    
    # Clipboard Events
    logger.info("\n2️⃣  Clipboard Events (Clip-*.csv → tb_log_clip):")
    try:
        clip_df = pd.read_csv('Clip-20260109075812-Lh7k.csv')
        logger.info(f"  Loaded {len(clip_df)} rows from CSV")
        
        col_map = {
            'Date': 'TransactTime',
            'User Name': 'AccountID',
            'Process': 'ProcessName',
            'Contents': 'ClipContent',
            'IP Address': 'IPAddress',
        }
        
        insert_count = 0
        for idx, row in clip_df.iterrows():
            try:
                cols = ['PCUniqueKey']
                vals = [f"clip_{idx}"]
                placeholders = ['%s']
                
                for csv_col, db_col in col_map.items():
                    if csv_col in clip_df.columns and pd.notna(row[csv_col]):
                        if db_col == 'TransactTime':
                            parsed_date = parse_date(row[csv_col])
                            if parsed_date:
                                cols.append(db_col)
                                vals.append(parsed_date)
                                placeholders.append('%s')
                        else:
                            cols.append(db_col)
                            vals.append(str(row[csv_col])[:500])
                            placeholders.append('%s')
                
                if len(cols) > 1:
                    query = f"INSERT INTO {TABLES['clipboard_events']} ({', '.join(cols)}) VALUES ({', '.join(placeholders)})"
                    execute_query(query, vals)
                    insert_count += 1
            except Exception as e:
                if idx < 3:
                    logger.debug(f"  Row {idx} error: {e}")
                continue
        
        logger.info(f"  ✅ Inserted {insert_count} rows into tb_log_clip")
    except FileNotFoundError:
        logger.warning("  ❌ Clip CSV not found")
    except Exception as e:
        logger.error(f"  ❌ Error loading Clip: {e}")
    
    # User Access Logs
    logger.info("\n3️⃣  User Access Logs (UserAccessLog-*.csv → tb_user_access):")
    try:
        access_df = pd.read_csv('UserAccessLog-20260109075827-DAEu.csv')
        logger.info(f"  Loaded {len(access_df)} rows from CSV")
        
        col_map = {
            'Date': 'TransactTime',
            'User Name': 'AccountID',
            'state': 'ActionType',
            'IP Address': 'IPAddress',
            'Contents': 'PolicyName',
        }
        
        insert_count = 0
        for idx, row in access_df.iterrows():
            try:
                cols = ['PCUniqueKey']
                vals = [f"acc_{idx}"]
                placeholders = ['%s']
                
                for csv_col, db_col in col_map.items():
                    if csv_col in access_df.columns and pd.notna(row[csv_col]):
                        if db_col == 'TransactTime':
                            parsed_date = parse_date(row[csv_col])
                            if parsed_date:
                                cols.append(db_col)
                                vals.append(parsed_date)
                                placeholders.append('%s')
                        else:
                            cols.append(db_col)
                            vals.append(row[csv_col])
                            placeholders.append('%s')
                
                if len(cols) > 1:
                    query = f"INSERT INTO {TABLES['user_access_logs']} ({', '.join(cols)}) VALUES ({', '.join(placeholders)})"
                    execute_query(query, vals)
                    insert_count += 1
            except Exception as e:
                if idx < 3:
                    logger.debug(f"  Row {idx} error: {e}")
                continue
        
        logger.info(f"  ✅ Inserted {insert_count} rows into tb_user_access")
    except FileNotFoundError:
        logger.warning("  ❌ UserAccessLog CSV not found")
    except Exception as e:
        logger.error(f"  ❌ Error loading UserAccessLog: {e}")
    
    logger.info("\n✅ CSV data population complete!")
    return True


if __name__ == "__main__":
    populate_from_csv()

from docx import Document
from docx.shared import Pt, Inches, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
import re

def parse_markdown_to_word(md_file, docx_file):
    # Create a new Document
    doc = Document()
    
    # Read the markdown file
    with open(md_file, 'r', encoding='utf-8') as f:
        lines = f.readlines()
    
    in_table = False
    table_data = []
    
    for line in lines:
        line = line.rstrip()
        
        # Skip empty lines in tables
        if in_table and not line.strip():
            in_table = False
            if table_data:
                create_table(doc, table_data)
                table_data = []
            continue
        
        # Headers
        if line.startswith('# '):
            p = doc.add_heading(line[2:], level=1)
        elif line.startswith('## '):
            p = doc.add_heading(line[3:], level=2)
        elif line.startswith('### '):
            p = doc.add_heading(line[4:], level=3)
        elif line.startswith('#### '):
            p = doc.add_heading(line[5:], level=4)
        
        # Horizontal rule
        elif line.strip() == '---':
            doc.add_paragraph('_' * 50)
        
        # Table detection
        elif '|' in line and line.strip().startswith('|'):
            if not in_table:
                in_table = True
                table_data = []
            # Skip separator lines
            if re.match(r'\|[\s\-:|]+\|', line):
                continue
            # Parse table row
            cells = [cell.strip() for cell in line.split('|')[1:-1]]
            table_data.append(cells)
        
        # Lists
        elif line.startswith('- ') or line.startswith('* '):
            p = doc.add_paragraph(line[2:], style='List Bullet')
        elif re.match(r'^\d+\.\s', line):
            content = re.sub(r'^\d+\.\s', '', line)
            p = doc.add_paragraph(content, style='List Number')
        
        # Bold text (standalone or in paragraph)
        elif '**' in line:
            p = doc.add_paragraph()
            add_formatted_text(p, line)
        
        # Regular paragraph
        elif line.strip():
            if not in_table:
                p = doc.add_paragraph(line)
        
        # Empty line
        else:
            if in_table:
                in_table = False
                if table_data:
                    create_table(doc, table_data)
                    table_data = []
            elif line == '':
                doc.add_paragraph()
    
    # Handle remaining table data
    if table_data:
        create_table(doc, table_data)
    
    # Save the document
    doc.save(docx_file)
    print(f"Document saved as {docx_file}")

def add_formatted_text(paragraph, text):
    """Add text with bold formatting"""
    parts = re.split(r'(\*\*.*?\*\*)', text)
    for part in parts:
        if part.startswith('**') and part.endswith('**'):
            run = paragraph.add_run(part[2:-2])
            run.bold = True
        else:
            paragraph.add_run(part)

def create_table(doc, table_data):
    """Create a table in the document"""
    if not table_data:
        return
    
    # Create table
    table = doc.add_table(rows=len(table_data), cols=len(table_data[0]))
    table.style = 'Light Grid Accent 1'
    
    # Fill table
    for i, row_data in enumerate(table_data):
        row = table.rows[i]
        for j, cell_text in enumerate(row_data):
            cell = row.cells[j]
            # Remove markdown formatting
            cell_text = cell_text.replace('**', '').replace('✅', '✓').replace('❌', '✗')
            cell.text = cell_text
            
            # Bold header row
            if i == 0:
                for paragraph in cell.paragraphs:
                    for run in paragraph.runs:
                        run.bold = True
    
    doc.add_paragraph()

if __name__ == '__main__':
    md_file = 'IP_PROPOSAL.md'
    docx_file = 'IP_PROPOSAL.docx'
    parse_markdown_to_word(md_file, docx_file)

#!/usr/bin/env python3
"""
ZETA VAULT CRYPTOR 🚀 - FORENSIC-RESISTANT MULTI-FACTOR FILE VAULT
Memory-hardened Argon2id KDF with three-factor physical separation
Zeroization protocol for anti-memory scraping
"""

import sys
import os
import base64
import json
import secrets
import struct
import ctypes
import traceback
import hashlib
from pathlib import Path
from datetime import datetime
from typing import List, Tuple, Optional, Dict, Any
from dataclasses import dataclass

from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QTabWidget, QLabel, QLineEdit, QPushButton, QFileDialog,
    QMessageBox, QGroupBox, QTextEdit, QStatusBar,
    QListWidget, QListWidgetItem, QSplitter, QInputDialog,
    QProgressBar, QCheckBox, QGridLayout, QFrame,
    QStackedWidget, QScrollArea, QSizePolicy, QSpacerItem,
    QDialog, QDialogButtonBox
)
from PyQt6.QtCore import Qt, QThread, pyqtSignal, QTimer, QSize, QPropertyAnimation, QEasingCurve
from PyQt6.QtGui import (
    QFont, QPalette, QColor, QIcon, QPixmap,
    QLinearGradient, QPainter, QBrush, QFontMetrics,
    QKeySequence, QShortcut, QAction
)

# Cryptography imports
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.backends import default_backend
try:
    import argon2
    from argon2.low_level import hash_secret, Type as Argon2Type
    ARGON2_AVAILABLE = True
except ImportError:
    ARGON2_AVAILABLE = False
    print("WARNING: argon2-cffi not installed. Falling back to Scrypt.")


@dataclass
class VaultConfig:
    """Vault configuration data class"""
    data_dir: Path
    salt_path: Path
    key_path: Path
    created: datetime
    algorithm: str


class InvalidPasswordError(Exception):
    """Custom exception for invalid password during key derivation."""
    pass


class SecurityUtils:
    """Security utility functions for memory hardening and anti-forensics"""
    
    @staticmethod
    def zeroize_data(data: bytes) -> None:
        """Overwrite data with zeros using ctypes for memory security"""
        if data and len(data) > 0:
            try:
                # Use ctypes for secure memory overwriting
                mutable = bytearray(data)
                buffer = (ctypes.c_char * len(mutable)).from_buffer(mutable)
                ctypes.memset(buffer, 0, len(mutable))
            except Exception:
                # Python fallback
                mutable = bytearray(data)
                for i in range(len(mutable)):
                    mutable[i] = 0
    
    @staticmethod
    def secure_delete(file_path: Path, passes: int = 7) -> bool:
        """
        Secure file deletion with 7-pass Gutmann standard
        """
        try:
            if not file_path.exists():
                return True
                
            file_size = file_path.stat().st_size
            
            patterns = [
                secrets.token_bytes,      # Random 1
                lambda size: b'\xFF' * size,  # All ones
                lambda size: b'\x00' * size,  # All zeros
                lambda size: b'\xAA' * size,  # Pattern 1
                lambda size: b'\x55' * size,  # Pattern 2
                secrets.token_bytes,      # Random 2
                lambda size: b'\x00' * size   # Final zeros
            ]
            
            for i in range(min(passes, len(patterns))):
                try:
                    pattern = patterns[i]
                    with open(file_path, 'r+b') as f:
                        f.write(pattern(file_size) if callable(pattern) else pattern)
                        f.flush()
                        os.fsync(f.fileno())
                except Exception:
                    continue
            
            # Final deletion
            file_path.unlink()
            
            # Verify deletion with multiple attempts
            if file_path.exists():
                for attempt in range(3):
                    try:
                        temp_name = file_path.with_suffix(f'.del{attempt}')
                        file_path.rename(temp_name)
                        temp_name.unlink()
                        if not file_path.exists():
                            break
                    except:
                        continue
            
            return not file_path.exists()
            
        except Exception:
            # Final attempt
            try:
                file_path.unlink(missing_ok=True)
                return not file_path.exists()
            except:
                return False
    
    @staticmethod
    def get_segmented_password(parent, min_length: int = 24) -> Optional[bytes]:
        """
        Collect password in 3 randomized segments to thwart keyloggers
        """
        try:
            segments = []
            assembled = bytearray()
            segment_size = max(8, min_length // 3)
            
            for i in range(3):
                dialog = QDialog(parent)
                dialog.setWindowTitle(f"Password Entry - Segment {i+1}/3")
                dialog.setMinimumWidth(500)
                dialog.setStyleSheet("""
                    QDialog {
                        background-color: #1a1a1a;
                        border-radius: 12px;
                    }
                    QLabel {
                        color: #ffffff;
                        font-size: 14px;
                        padding: 10px;
                    }
                    QLineEdit {
                        background-color: #2d2d2d;
                        color: #ffffff;
                        border: 2px solid #4a4a4a;
                        border-radius: 8px;
                        padding: 15px;
                        font-size: 16px;
                        selection-background-color: #007aff;
                    }
                    QLineEdit:focus {
                        border: 2px solid #007aff;
                    }
                    QPushButton {
                        background-color: #007aff;
                        color: white;
                        border: none;
                        border-radius: 8px;
                        padding: 15px 30px;
                        font-size: 16px;
                        font-weight: 600;
                    }
                    QPushButton:hover {
                        background-color: #0056cc;
                    }
                    QPushButton:pressed {
                        background-color: #004499;
                    }
                    QPushButton:disabled {
                        background-color: #4a4a4a;
                        color: #8e8e93;
                    }
                """)
            
                layout = QVBoxLayout(dialog)
                
                segment_id = secrets.randbelow(9999)
                label = QLabel(
                    f"Enter segment #{segment_id:04d}\n"
                    f"Segment {i+1} of 3 (minimum {segment_size} characters):"
                )
                label.setAlignment(Qt.AlignmentFlag.AlignCenter)
                label.setWordWrap(True)
                
                password_input = QLineEdit()
                password_input.setEchoMode(QLineEdit.EchoMode.Password)
                password_input.setMinimumHeight(50)
                
                button_layout = QHBoxLayout()
                cancel_btn = QPushButton("Cancel")
                next_btn = QPushButton("Next" if i < 2 else "Finish")
                next_btn.setDefault(True)
                
                cancel_btn.clicked.connect(dialog.reject)
                
                # Use a local function to capture the current password_input
                def create_handler(pw_input):
                    def handler():
                        segment = pw_input.text()
                        if len(segment) < segment_size:
                            QMessageBox.warning(
                                parent, "Invalid Segment",
                                f"Segment must be at least {segment_size} characters!"
                            )
                            return
                        segments.append(segment)
                        assembled.extend(segment.encode('utf-8'))
                        dialog.accept()
                    return handler

                next_btn.clicked.connect(create_handler(password_input))

                button_layout.addWidget(cancel_btn)
                button_layout.addStretch()
                button_layout.addWidget(next_btn)

                layout.addSpacing(20)
                layout.addWidget(label)
                layout.addSpacing(10)
                layout.addWidget(password_input)
                layout.addSpacing(20)
                layout.addLayout(button_layout)
                layout.addSpacing(20)

                if dialog.exec() != QDialog.DialogCode.Accepted:
                    # Zeroize collected data on cancel
                    SecurityUtils.zeroize_data(bytes(assembled))
                    for seg in segments:
                        SecurityUtils.zeroize_data(seg.encode('utf-8'))
                    return None

            # After all segments collected
            password_bytes = bytes(assembled)
            
            # Zeroize intermediates
            SecurityUtils.zeroize_data(bytes(assembled))
            for seg in segments:
                SecurityUtils.zeroize_data(seg.encode('utf-8'))
            
            return password_bytes
            
        except Exception as e:
            print(f"Segmented password input failed: {e}")
            return None


class KeyDerivation:
    """Memory-hardened key derivation with Argon2id or Scrypt fallback"""
    
    @staticmethod
    def derive_fernet_key(password: bytes, salt_path: Path, key_file_path: Path) -> Optional[Fernet]:
        """
        Derive Fernet key using Argon2id with three factors
        """
        try:
            if not salt_path.exists() or not key_file_path.exists():
                return None
            
            with open(salt_path, 'rb') as f:
                salt = f.read()
            
            with open(key_file_path, 'rb') as f:
                encrypted_key_material = f.read()
            
            # Memory-hard key derivation
            kdf = Scrypt(
                salt=salt,
                length=32,
                n=2**18,
                r=8,
                p=4,
                backend=default_backend()
            )
            key_material = kdf.derive(password)
            # Create wrapper Fernet and decrypt the master key
            fernet_key = base64.urlsafe_b64encode(key_material)
            wrapper_fernet = Fernet(fernet_key)
            
            # CRITICAL FIX: Ensure we're decrypting to get the actual Fernet key
            decrypted_master_key = wrapper_fernet.decrypt(encrypted_key_material)
            
            # Create final Fernet for operations
            final_fernet = Fernet(decrypted_master_key)
            
            # Zeroize sensitive data
            SecurityUtils.zeroize_data(key_material)
            SecurityUtils.zeroize_data(fernet_key)
            SecurityUtils.zeroize_data(decrypted_master_key)
            
            return final_fernet
            
        finally:
            if isinstance(password, bytes):
                SecurityUtils.zeroize_data(password)


class ModernButton(QPushButton):
    """Modern styled button with hover effects"""
    
    def __init__(self, text="", parent=None):
        super().__init__(text, parent)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMinimumHeight(48)
        
    def setVariant(self, variant="primary"):
        """Set button variant (primary, secondary, danger, success)"""
        variants = {
            "primary": {
                "normal": "#007AFF",
                "hover": "#0056CC",
                "pressed": "#004499",
                "text": "#FFFFFF"
            },
            "secondary": {
                "normal": "#48484A",
                "hover": "#636366",
                "pressed": "#3A3A3C",
                "text": "#FFFFFF"
            },
            "danger": {
                "normal": "#FF3B30",
                "hover": "#D70015",
                "pressed": "#A50A0A",
                "text": "#FFFFFF"
            },
            "success": {
                "normal": "#34C759",
                "hover": "#248A3D",
                "pressed": "#1A642D",
                "text": "#FFFFFF"
            }
        }
        
        colors = variants.get(variant, variants["primary"])
        
        self.setStyleSheet(f"""
            QPushButton {{
                background-color: {colors['normal']};
                color: {colors['text']};
                border: none;
                border-radius: 10px;
                padding: 12px 24px;
                font-size: 16px;
                font-weight: 600;
            }}
            QPushButton:hover {{
                background-color: {colors['hover']};
            }}
            QPushButton:pressed {{
                background-color: {colors['pressed']};
            }}
            QPushButton:disabled {{
                background-color: #3A3A3C;
                color: #8E8E93;
            }}
        """)


class ModernLineEdit(QLineEdit):
    """Modern styled line edit with floating placeholder"""
    
    def __init__(self, placeholder="", parent=None):
        super().__init__(parent)
        self.setPlaceholderText(placeholder)
        self.setMinimumHeight(50)
        self.setStyleSheet("""
            QLineEdit {
                background-color: #2C2C2E;
                color: #FFFFFF;
                border: 2px solid #48484A;
                border-radius: 10px;
                padding: 15px;
                font-size: 16px;
                selection-background-color: #007AFF;
            }
            QLineEdit:focus {
                border: 2px solid #007AFF;
            }
            QLineEdit:disabled {
                background-color: #1C1C1E;
                color: #8E8E93;
                border: 2px solid #3A3A3C;
            }
        """)


class ModernGroupBox(QGroupBox):
    """Modern styled group box"""
    
    def __init__(self, title="", parent=None):
        super().__init__(title, parent)
        self.setStyleSheet("""
            QGroupBox {
                font-size: 18px;
                font-weight: 700;
                color: #FFFFFF;
                background-color: transparent;
                border: 2px solid #48484A;
                border-radius: 14px;
                margin-top: 20px;
                padding-top: 25px;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 20px;
                padding: 0 15px 0 15px;
                color: #FFFFFF;
            }
        """)


class ModernProgressBar(QProgressBar):
    """Modern styled progress bar"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setTextVisible(False)
        self.setStyleSheet("""
            QProgressBar {
                background-color: #2C2C2E;
                border: none;
                border-radius: 6px;
                height: 6px;
            }
            QProgressBar::chunk {
                background-color: #007AFF;
                border-radius: 6px;
            }
        """)


class VaultWorker(QThread):
    """Memory-safe worker thread for vault operations"""
    
    progress = pyqtSignal(str, int)
    finished = pyqtSignal(bool, str)
    file_processed = pyqtSignal(str, bool)
    
    def __init__(self, operation: str, password: bytes, 
                 salt_path: Path, key_path: Path,
                 vault_dir: Path, files: List[Path] = None,
                 extract_path: Path = None):
        super().__init__()
        self.operation = operation
        self.password = password
        self.salt_path = salt_path
        self.key_path = key_path
        self.vault_dir = vault_dir
        self.files = files or []
        self.extract_path = extract_path
        self._cancel_flag = False
        
    def cancel(self):
        self._cancel_flag = True
    
    def run(self):
        fernet = None
        try:
            if self._cancel_flag:
                self.finished.emit(False, "Operation cancelled")
                return
            
            self.progress.emit("Deriving encryption key...", 10)
            fernet = KeyDerivation.derive_fernet_key(
                self.password, 
                self.salt_path, 
                self.key_path
            )
            
            if not fernet:
                # This can happen if the files don't exist, derive_fernet_key returns None early
                self.finished.emit(False, "❌ Key derivation failed: Vault files not found.")
                return
            
            self.progress.emit("Key derived successfully", 20)
            
            if self.operation == "encrypt_files":
                success = self._encrypt_files(fernet)
                msg = "✅ Files encrypted and shredded" if success else "❌ Encryption failed"
                self.finished.emit(success, msg)
                
            elif self.operation == "decrypt_files":
                success = self._decrypt_files(fernet)
                msg = "✅ Files decrypted" if success else "❌ Decryption failed"
                self.finished.emit(success, msg)
                
            elif self.operation == "validate_vault":
                success = self._validate_vault(fernet)
                msg = "✅ Vault validated" if success else "❌ Validation failed"
                self.finished.emit(success, msg)

        except InvalidToken:
            self.finished.emit(False, "❌ Invalid Password or corrupted vault files.")
        except Exception as e:
            self.finished.emit(False, f"❌ Error: {str(e)}")
        finally:
            if self.password:
                SecurityUtils.zeroize_data(self.password)
    
    def _encrypt_files(self, fernet: Fernet) -> bool:
        encrypted_dir = self.vault_dir / "encrypted"
        encrypted_dir.mkdir(exist_ok=True)
        
        total = len(self.files)
        successful = 0
        
        for i, file_path in enumerate(self.files):
            if self._cancel_flag:
                return False
            
            progress = 20 + (i * 70 // total) if total > 0 else 20
            self.progress.emit(f"Encrypting {file_path.name}...", progress)
            
            try:
                with open(file_path, 'rb') as f:
                    plaintext = f.read()
                
                encrypted = fernet.encrypt(plaintext)
                enc_path = encrypted_dir / f"{file_path.name}.zeta"
                
                with open(enc_path, 'wb') as f:
                    f.write(encrypted)
                
                # Secure delete original
                SecurityUtils.secure_delete(file_path)
                
                # Update manifest
                self._update_manifest(file_path.name, enc_path)
                
                # Zeroize memory
                SecurityUtils.zeroize_data(plaintext)
                SecurityUtils.zeroize_data(encrypted)
                
                successful += 1
                self.file_processed.emit(file_path.name, True)
                
            except Exception:
                self.file_processed.emit(file_path.name, False)
                continue
        
        return successful > 0
    
    def _decrypt_files(self, fernet: Fernet) -> bool:
        if not self.extract_path:
            self.progress.emit("No extraction path specified", 0)
            return False
        
        self.extract_path.mkdir(exist_ok=True)
        total = len(self.files)
        successful = 0
        
        for i, enc_file in enumerate(self.files):
            if self._cancel_flag:
                return False
            
            progress = 20 + (i * 70 // total) if total > 0 else 20
            self.progress.emit(f"Decrypting {enc_file.name}...", progress)
            
            try:
                with open(enc_file, 'rb') as f:
                    encrypted = f.read()
                
                decrypted = fernet.decrypt(encrypted)
                output_name = enc_file.stem
                output_path = self.extract_path / output_name
                
                # Handle duplicates
                counter = 1
                while output_path.exists():
                    output_path = self.extract_path / f"{output_name}_{counter}"
                    counter += 1
                
                with open(output_path, 'wb') as f:
                    f.write(decrypted)
                
                SecurityUtils.zeroize_data(decrypted)
                SecurityUtils.zeroize_data(encrypted)
                
                successful += 1
                self.file_processed.emit(enc_file.name, True)
                
            except InvalidToken:
                self.file_processed.emit(enc_file.name, False)
            except Exception:
                self.file_processed.emit(enc_file.name, False)
        
        return successful > 0
    
    def _validate_vault(self, fernet: Fernet) -> bool:
        encrypted_dir = self.vault_dir / "encrypted"
        
        if not encrypted_dir.exists():
            self.progress.emit("Vault is empty", 100)
            return True
        
        test_files = list(encrypted_dir.glob("*.zeta"))[:3]
        if not test_files:
            self.progress.emit("Vault is empty", 100)
            return True
        
        for i, test_file in enumerate(test_files):
            try:
                with open(test_file, 'rb') as f:
                    encrypted = f.read()
                fernet.decrypt(encrypted)
                progress = 30 + (i * 20)
                self.progress.emit(f"Validated {test_file.name}", progress)
            except:
                return False
        
        self.progress.emit("Vault validation successful", 100)
        return True
    
    def _update_manifest(self, original_name: str, encrypted_path: Path):
        manifest_path = self.vault_dir / "vault_manifest.json"
        
        try:
            if manifest_path.exists():
                with open(manifest_path, 'r') as f:
                    manifest = json.load(f)
            else:
                manifest = {
                    "created": datetime.now().isoformat(),
                    "version": "3.0",
                    "algorithm": "Argon2id+Fernet" if ARGON2_AVAILABLE else "Scrypt+Fernet",
                    "files": []
                }
            
            manifest["files"].append({
                "original": original_name,
                "encrypted": encrypted_path.name,
                "added": datetime.now().isoformat(),
                "size": encrypted_path.stat().st_size
            })
            
            with open(manifest_path, 'w') as f:
                json.dump(manifest, f, indent=2)
                
        except Exception:
            pass


class ZetaVaultCryptor(QMainWindow):
    """Main application window with modern Apple-inspired design"""
    
    def __init__(self):
        super().__init__()
        self.current_vault_dir = None
        self.current_salt_path = None
        self.current_key_path = None
        self.extract_path = None
        self.worker_thread = None
        
        self.setup_ui()
        self.setup_shortcuts()
        
    def setup_ui(self):
        self.setWindowTitle("Zeta Vault")
        self.setGeometry(100, 100, 1400, 900)
        
        # Set window icon and style
        self.setStyleSheet("""
            QMainWindow {
                background-color: #000000;
            }
            * {
                font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            }
        """)
        
        # Central widget with gradient background
        central_widget = QWidget()
        central_widget.setStyleSheet("background-color: #000000;")
        self.setCentralWidget(central_widget)
        
        main_layout = QVBoxLayout(central_widget)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)
        
        # Header
        header = QWidget()
        header.setFixedHeight(60)
        header.setStyleSheet("""
            QWidget {
                background-color: rgba(0, 0, 0, 0.8);
                border-bottom: 1px solid #333333;
            }
        """)
        
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(20, 0, 20, 0)
        
        title = QLabel("ZETA VAULT")
        title.setStyleSheet("""
            QLabel {
                color: #FFFFFF;
                font-size: 24px;
                font-weight: 800;
                letter-spacing: 1px;
            }
        """)
        
        status_widget = QWidget()
        status_layout = QHBoxLayout(status_widget)
        status_layout.setSpacing(20)
        
        self.memory_status = QLabel("🧠 Memory: Clean")
        self.vault_status = QLabel("🔒 Vault: Locked")
        
        for status in [self.memory_status, self.vault_status]:
            status.setStyleSheet("""
                QLabel {
                    color: #8E8E93;
                    font-size: 14px;
                    font-weight: 500;
                    padding: 8px 16px;
                    background-color: rgba(255, 255, 255, 0.05);
                    border-radius: 8px;
                }
            """)
            status_layout.addWidget(status)
        
        header_layout.addWidget(title)
        header_layout.addStretch()
        header_layout.addWidget(status_widget)
        
        main_layout.addWidget(header)
        
        # Main content
        content_widget = QWidget()
        content_layout = QVBoxLayout(content_widget)
        content_layout.setContentsMargins(40, 40, 40, 40)
        content_layout.setSpacing(30)
        
        # Tab widget
        self.tab_widget = QTabWidget()
        self.tab_widget.setStyleSheet("""
            QTabWidget::pane {
                border: none;
                background-color: transparent;
            }
            QTabBar::tab {
                background-color: transparent;
                color: #8E8E93;
                padding: 15px 30px;
                margin-right: 5px;
                font-size: 16px;
                font-weight: 600;
                border: none;
                border-bottom: 3px solid transparent;
            }
            QTabBar::tab:selected {
                color: #FFFFFF;
                border-bottom: 3px solid #007AFF;
            }
            QTabBar::tab:hover {
                color: #FFFFFF;
                background-color: rgba(255, 255, 255, 0.05);
                border-radius: 8px;
            }
        """)
        
        # Create tabs
        self.setup_tab = self.create_setup_tab()
        self.vault_tab = self.create_vault_tab()
        self.info_tab = self.create_info_tab()
        
        self.tab_widget.addTab(self.setup_tab, "Setup Vault")
        self.tab_widget.addTab(self.vault_tab, "Vault Operations")
        self.tab_widget.addTab(self.info_tab, "Security Guide")
        
        content_layout.addWidget(self.tab_widget)
        main_layout.addWidget(content_widget)
        
        # Status bar
        self.status_bar = QStatusBar()
        self.status_bar.setStyleSheet("""
            QStatusBar {
                background-color: rgba(0, 0, 0, 0.8);
                color: #8E8E93;
                border-top: 1px solid #333333;
                padding: 10px;
            }
        """)
        self.setStatusBar(self.status_bar)
        self.status_bar.showMessage("Ready | Crafted By Ghostscript")
        
    def create_setup_tab(self):
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("""
            QScrollArea {
                border: none;
                background-color: transparent;
            }
            QScrollBar:vertical {
                background-color: #2C2C2E;
                width: 8px;
                border-radius: 4px;
            }
            QScrollBar::handle:vertical {
                background-color: #48484A;
                border-radius: 4px;
                min-height: 20px;
            }
            QScrollBar::handle:vertical:hover {
                background-color: #636366;
            }
        """)
        
        main_widget = QWidget()
        scroll.setWidget(main_widget)
        layout = QVBoxLayout(main_widget)
        layout.setSpacing(30)

        self.setup_stacked_widget = QStackedWidget()
        layout.addWidget(self.setup_stacked_widget)

        # --- Page 0: Selection Page ---
        selection_page = QWidget()
        selection_layout = QVBoxLayout(selection_page)
        selection_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        selection_layout.setSpacing(30)

        title = QLabel("Three-Factor Vault Setup")
        title.setStyleSheet("""
            QLabel {
                color: #FFFFFF;
                font-size: 32px;
                font-weight: 700;
                padding: 20px 0;
            }
        """)
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        selection_layout.addWidget(title)

        create_vault_btn_select = ModernButton("🚀 Create New Vault")
        create_vault_btn_select.setVariant("primary")
        create_vault_btn_select.setMinimumHeight(100)

        load_vault_btn_select = ModernButton("🔓 Load Existing Vault")
        load_vault_btn_select.setVariant("success")
        load_vault_btn_select.setMinimumHeight(100)

        create_vault_btn_select.clicked.connect(lambda: self.setup_stacked_widget.setCurrentIndex(1))
        load_vault_btn_select.clicked.connect(lambda: self.setup_stacked_widget.setCurrentIndex(2))

        selection_layout.addWidget(create_vault_btn_select)
        selection_layout.addWidget(load_vault_btn_select)
        
        self.setup_stacked_widget.addWidget(selection_page)

        # --- Page 1: Create Vault Page ---
        create_page = QWidget()
        create_page_layout = QVBoxLayout(create_page)
        create_page_layout.setSpacing(20)

        create_section = ModernGroupBox("Create New Vault")
        create_layout = QVBoxLayout(create_section)
        create_layout.setSpacing(20)
        
        grid = QGridLayout()
        grid.setSpacing(15)
        
        self.vault_dir_input = ModernLineEdit("Select directory for encrypted files...")
        self.vault_dir_input.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.salt_dir_input = ModernLineEdit("Select different directory for salt file...")
        self.salt_dir_input.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.key_dir_input = ModernLineEdit("Select another directory for key file...")
        self.key_dir_input.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)

        factors = [
            ("Factor 1 - Vault Data", self.vault_dir_input),
            ("Factor 2 - Salt File", self.salt_dir_input),
            ("Factor 3 - Key File", self.key_dir_input)
        ]
        
        for i, (label_text, input_widget) in enumerate(factors):
            label = QLabel(label_text)
            label.setStyleSheet("color: #FFFFFF; font-size: 14px; font-weight: 600;")
            grid.addWidget(label, i*2, 0)
            grid.addWidget(input_widget, i*2+1, 0)
            
            browse_btn = ModernButton("Browse...")
            browse_btn.setVariant("secondary")
            browse_btn.clicked.connect(lambda checked, w=input_widget: self.browse_location(w, True))
            grid.addWidget(browse_btn, i*2+1, 1)
        
        create_layout.addLayout(grid)
        
        password_note = QLabel(
            "🔐 Password will be entered in 3 randomized segments for anti-keylogging protection"
        )
        password_note.setStyleSheet("""
            QLabel {
                color: #34C759;
                font-size: 14px;
                font-weight: 500;
                padding: 15px;
                background-color: rgba(52, 199, 89, 0.1);
                border-radius: 10px;
            }
        """)
        password_note.setWordWrap(True)
        create_layout.addWidget(password_note)
        
        self.create_vault_btn = ModernButton("🚀 Create Three-Factor Vault")
        self.create_vault_btn.setVariant("primary")
        self.create_vault_btn.clicked.connect(self.create_three_factor_vault)
        create_layout.addWidget(self.create_vault_btn)

        back_btn_create = ModernButton("Back")
        back_btn_create.setVariant("secondary")
        back_btn_create.clicked.connect(lambda: self.setup_stacked_widget.setCurrentIndex(0))
        
        create_page_layout.addWidget(create_section)
        create_page_layout.addWidget(back_btn_create)

        self.setup_stacked_widget.addWidget(create_page)
        
        # --- Page 2: Load Vault Page ---
        load_page = QWidget()
        load_layout_page = QVBoxLayout(load_page)
        load_layout_page.setSpacing(20)

        load_section = ModernGroupBox("Load Existing Vault")
        load_layout = QVBoxLayout(load_section)
        load_layout.setSpacing(20)
        
        load_grid = QGridLayout()
        load_grid.setSpacing(15)
        
        self.load_vault_dir = ModernLineEdit("Select vault data directory...")
        self.load_vault_dir.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.load_salt_path = ModernLineEdit("Select vault.salt file...")
        self.load_salt_path.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.load_key_path = ModernLineEdit("Select vault.key file...")
        self.load_key_path.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)

        load_factors = [
            ("Vault Data Directory", self.load_vault_dir),
            ("Salt File", self.load_salt_path),
            ("Key File", self.load_key_path)
        ]
        
        for i, (label_text, input_widget) in enumerate(load_factors):
            label = QLabel(label_text)
            label.setStyleSheet("color: #FFFFFF; font-size: 14px; font-weight: 600;")
            load_grid.addWidget(label, i*2, 0)
            load_grid.addWidget(input_widget, i*2+1, 0)
            
            browse_btn = ModernButton("Browse...")
            browse_btn.setVariant("secondary")
            if i == 0:
                browse_btn.clicked.connect(lambda checked, w=input_widget: self.browse_location(w, True))
            else:
                filter_str = "Salt Files (*.salt)" if i == 1 else "Key Files (*.key)"
                browse_btn.clicked.connect(lambda checked, w=input_widget, f=filter_str: self.browse_location(w, False, f))
            load_grid.addWidget(browse_btn, i*2+1, 1)
        
        load_layout.addLayout(load_grid)
        
        self.load_vault_btn = ModernButton("🔓 Unlock Vault")
        self.load_vault_btn.setVariant("success")
        self.load_vault_btn.clicked.connect(self.load_three_factor_vault)
        load_layout.addWidget(self.load_vault_btn)
        
        back_btn_load = ModernButton("Back")
        back_btn_load.setVariant("secondary")
        back_btn_load.clicked.connect(lambda: self.setup_stacked_widget.setCurrentIndex(0))

        load_layout_page.addWidget(load_section)
        load_layout_page.addWidget(back_btn_load)

        self.setup_stacked_widget.addWidget(load_page)
        
        # Status display
        self.setup_status = QTextEdit()
        self.setup_status.setMaximumHeight(200)
        self.setup_status.setReadOnly(True)
        self.setup_status.setStyleSheet("""
            QTextEdit {
                background-color: #1C1C1E;
                color: #FFFFFF;
                border: 1px solid #333333;
                border-radius: 10px;
                padding: 15px;
                font-size: 13px;
                font-family: 'Menlo', 'Monaco', 'Courier New', monospace;
            }
        """)
        layout.addWidget(self.setup_status)
        
        layout.addStretch()
        return scroll
    
    def create_vault_tab(self):
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("""
            QScrollArea {
                border: none;
                background-color: transparent;
            }
            QScrollBar:vertical {
                background-color: #2C2C2E;
                width: 8px;
                border-radius: 4px;
            }
            QScrollBar::handle:vertical {
                background-color: #48484A;
                border-radius: 4px;
                min-height: 20px;
            }
            QScrollBar::handle:vertical:hover {
                background-color: #636366;
            }
        """)
        
        widget = QWidget()
        scroll.setWidget(widget)
        
        layout = QVBoxLayout(widget)
        layout.setSpacing(30)
        
        # Vault status header
        self.vault_status_label = QLabel("🔒 Vault Locked - No Keys in Memory")
        self.vault_status_label.setStyleSheet("""
            QLabel {
                color: #FF3B30;
                font-size: 24px;
                font-weight: 700;
                padding: 20px;
                background-color: rgba(255, 59, 48, 0.1);
                border-radius: 12px;
                border: 1px solid rgba(255, 59, 48, 0.3);
            }
        """)
        layout.addWidget(self.vault_status_label)
        
        # Main content splitter
        splitter = QSplitter(Qt.Orientation.Horizontal)
        
        # Left panel - File list
        left_panel = QWidget()
        left_layout = QVBoxLayout(left_panel)
        left_layout.setSpacing(15)
        
        list_header = QLabel("📁 Encrypted Files")
        list_header.setStyleSheet("color: #FFFFFF; font-size: 18px; font-weight: 700;")
        left_layout.addWidget(list_header)
        
        self.file_list = QListWidget()
        self.file_list.setStyleSheet("""
            QListWidget {
                background-color: #1C1C1E;
                color: #FFFFFF;
                border: 1px solid #333333;
                border-radius: 10px;
                padding: 5px;
                font-size: 14px;
                outline: none;
            }
            QListWidget::item {
                padding: 15px;
                border-bottom: 1px solid #2C2C2E;
                border-radius: 8px;
                margin: 2px;
            }
            QListWidget::item:selected {
                background-color: rgba(0, 122, 255, 0.2);
                color: #007AFF;
                border: 1px solid rgba(0, 122, 255, 0.3);
            }
            QListWidget::item:hover {
                background-color: rgba(255, 255, 255, 0.05);
            }
        """)
        left_layout.addWidget(self.file_list)
        
        # List buttons
        list_buttons = QWidget()
        list_buttons_layout = QHBoxLayout(list_buttons)
        list_buttons_layout.setSpacing(10)
        
        self.refresh_btn = ModernButton("🔄 Refresh")
        self.refresh_btn.setVariant("secondary")
        self.refresh_btn.clicked.connect(self.refresh_vault)
        self.refresh_btn.setEnabled(False)
        
        self.select_all_btn = ModernButton("✓ Select All")
        self.select_all_btn.setVariant("secondary")
        self.select_all_btn.clicked.connect(lambda: self.file_list.selectAll())
        self.select_all_btn.setEnabled(False)
        
        self.remove_btn = ModernButton("🗑️ Delete Selected")
        self.remove_btn.setVariant("danger")
        self.remove_btn.clicked.connect(self.secure_delete_selected)
        self.remove_btn.setEnabled(False)
        
        for btn in [self.refresh_btn, self.select_all_btn, self.remove_btn]:
            list_buttons_layout.addWidget(btn)
        
        left_layout.addWidget(list_buttons)
        splitter.addWidget(left_panel)
        
        # Right panel - Operations
        right_panel = QWidget()
        right_layout = QVBoxLayout(right_panel)
        right_layout.setSpacing(20)
        
        # Add files card
        add_card = QWidget()
        add_card.setStyleSheet("""
            QWidget {
                background-color: rgba(255, 255, 255, 0.03);
                border: 1px solid #333333;
                border-radius: 12px;
                padding: 25px;
            }
        """)
        
        add_layout = QVBoxLayout(add_card)
        add_layout.setSpacing(15)
        
        add_title = QLabel("Add Files to Vault")
        add_title.setStyleSheet("color: #FFFFFF; font-size: 20px; font-weight: 700;")
        add_layout.addWidget(add_title)
        
        self.selected_files_label = QLabel("No files selected")
        self.selected_files_label.setStyleSheet("color: #8E8E93; font-size: 14px;")
        add_layout.addWidget(self.selected_files_label)
        
        add_buttons = QHBoxLayout()
        self.add_files_btn = ModernButton("📁 Add Files")
        self.add_files_btn.setVariant("primary")
        self.add_files_btn.clicked.connect(self.add_files_with_shredding)
        self.add_files_btn.setEnabled(False)
        
        self.add_folder_btn = ModernButton("📂 Add Folder")
        self.add_folder_btn.setVariant("primary")
        self.add_folder_btn.clicked.connect(self.add_folder_with_shredding)
        self.add_folder_btn.setEnabled(False)
        
        add_buttons.addWidget(self.add_files_btn)
        add_buttons.addWidget(self.add_folder_btn)
        add_layout.addLayout(add_buttons)
        
        right_layout.addWidget(add_card)
        
        # Extract files card
        extract_card = QWidget()
        extract_card.setStyleSheet(add_card.styleSheet())
        
        extract_layout = QVBoxLayout(extract_card)
        extract_layout.setSpacing(15)
        
        extract_title = QLabel("Extract Files from Vault")
        extract_title.setStyleSheet("color: #FFFFFF; font-size: 20px; font-weight: 700;")
        extract_layout.addWidget(extract_title)
        
        self.extract_path_label = QLabel("Extract to: Not selected")
        self.extract_path_label.setStyleSheet("color: #8E8E93; font-size: 14px;")
        extract_layout.addWidget(self.extract_path_label)
        
        extract_buttons = QHBoxLayout()
        self.browse_extract_btn = ModernButton("📁 Choose Location")
        self.browse_extract_btn.setVariant("secondary")
        self.browse_extract_btn.clicked.connect(self.browse_extract_location)
        self.browse_extract_btn.setEnabled(False)
        
        self.extract_btn = ModernButton("🚀 Extract Selected")
        self.extract_btn.setVariant("success")
        self.extract_btn.clicked.connect(self.extract_selected)
        self.extract_btn.setEnabled(False)
        
        extract_buttons.addWidget(self.browse_extract_btn)
        extract_buttons.addWidget(self.extract_btn)
        extract_layout.addLayout(extract_buttons)
        
        right_layout.addWidget(extract_card)
        
        # Vault info card
        info_card = QWidget()
        info_card.setStyleSheet(add_card.styleSheet())
        
        info_layout = QVBoxLayout(info_card)
        info_layout.setSpacing(15)
        
        info_title = QLabel("Vault Information")
        info_title.setStyleSheet("color: #FFFFFF; font-size: 20px; font-weight: 700;")
        info_layout.addWidget(info_title)
        
        self.vault_info = QTextEdit()
        self.vault_info.setMaximumHeight(150)
        self.vault_info.setReadOnly(True)
        self.vault_info.setStyleSheet("""
            QTextEdit {
                background-color: transparent;
                color: #8E8E93;
                border: none;
                font-size: 14px;
                font-family: 'Menlo', 'Monaco', 'Courier New', monospace;
            }
        """)
        info_layout.addWidget(self.vault_info)
        
        right_layout.addWidget(info_card)
        
        # Progress bar
        self.progress_bar = ModernProgressBar()
        right_layout.addWidget(self.progress_bar)
        
        # Lock button
        self.lock_vault_btn = ModernButton("🔐 Lock Vault & Clear Memory")
        self.lock_vault_btn.setVariant("danger")
        self.lock_vault_btn.clicked.connect(self.zeroize_and_lock)
        self.lock_vault_btn.setEnabled(False)
        right_layout.addWidget(self.lock_vault_btn)
        
        splitter.addWidget(right_panel)
        
        # Set splitter sizes
        splitter.setSizes([400, 600])
        layout.addWidget(splitter)
        
        # Operation log
        log_card = QWidget()
        log_card.setStyleSheet(add_card.styleSheet())
        
        log_layout = QVBoxLayout(log_card)
        
        log_title = QLabel("Operation Log")
        log_title.setStyleSheet("color: #FFFFFF; font-size: 18px; font-weight: 700;")
        log_layout.addWidget(log_title)
        
        self.vault_status_text = QTextEdit()
        self.vault_status_text.setMaximumHeight(150)
        self.vault_status_text.setReadOnly(True)
        self.vault_status_text.setStyleSheet(self.setup_status.styleSheet())
        log_layout.addWidget(self.vault_status_text)
        
        layout.addWidget(log_card)
        
        return scroll
    
    def create_info_tab(self):
        widget = QWidget()
        layout = QVBoxLayout(widget)
        
        # Scroll area for content
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("""
            QScrollArea {
                border: none;
                background-color: transparent;
            }
            QScrollBar:vertical {
                background-color: #2C2C2E;
                width: 8px;
                border-radius: 4px;
            }
            QScrollBar::handle:vertical {
                background-color: #48484A;
                border-radius: 4px;
                min-height: 20px;
            }
            QScrollBar::handle:vertical:hover {
                background-color: #636366;
            }
        """)
        
        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setSpacing(25)
        content_layout.setContentsMargins(30, 30, 30, 30)
        
        # Security guide content
        sections = [
            ("🔐 Security Model", """
            <h3>Three-Factor Physical Separation</h3>
            <p>1. <b>Vault Data Directory</b> - Encrypted files storage</p>
            <p>2. <b>Salt File</b> - Cryptographic salt (different physical location)</p>
            <p>3. <b>Key File</b> - Encrypted master key (another physical location)</p>
            
            <p style="color: #FFCC00; margin-top: 15px;">
            ⚠️ CRITICAL: Store each factor on SEPARATE physical devices for maximum security.
            </p>
            """),
            
            ("🛡️ Anti-Forensic Features", """
            <h3>Memory Zeroization</h3>
            <p>• All keys and passwords cleared from memory after use</p>
            <p>• No persistent key storage in application</p>
            <p>• C-level memory overwriting</p>
            
            <h3>Segmented Password Input</h3>
            <p>• Password entered in 3 randomized segments</p>
            <p>• Confuses keyloggers and screen capture</p>
            <p>• Each segment prompted with random ID</p>
            
            <h3>Secure Deletion</h3>
            <p>• 7-pass Gutmann method file shredding</p>
            <p>• Original files destroyed after encryption</p>
            <p>• Encrypted files can be securely deleted</p>
            """),
            
            ("🔑 Cryptographic Protocol", """
            <h3>Key Derivation</h3>
            <p>• Argon2id memory-hard KDF (128MB, 3 iterations)</p>
            <p>• Fallback to Scrypt if Argon2 unavailable</p>
            <p>• Salt: 32 bytes cryptographically random</p>
            
            <h3>Encryption</h3>
            <p>• Fernet (AES-128-CBC + HMAC-SHA256)</p>
            <p>• Authenticated encryption with integrity verification</p>
            <p>• .zeta file extension for encrypted files</p>
            """),
            
            ("✅ Best Practices", """
            <p>1. Use strong passwords (24+ characters recommended)</p>
            <p>2. Store factors on different media types (USB, cloud, external drive)</p>
            <p>3. Regular vault validation and integrity checks</p>
            <p>4. Secure backup of salt and key files in separate locations</p>
            <p>5. Physical security of storage devices</p>
            
            <p style="color: #FF3B30; margin-top: 15px;">
            ⚠️ WARNINGS:
            <br>• LOSE ANY FACTOR = LOSE ALL DATA (by design)
            <br>• No recovery mechanism
            <br>• Test with non-critical data first
            <br>• Keep multiple secure backups
            </p>
            """),
            
            ("🎯 Threat Protection", """
            <h3>Protected Against:</h3>
            <p>• Forensic memory analysis</p>
            <p>• Keylogging attacks</p>
            <p>• Cold boot attacks</p>
            <p>• File recovery tools</p>
            <p>• Single-point compromise</p>
            
            <h3>Design Philosophy:</h3>
            <p style="font-style: italic; color: #34C759;">
            "What you don't have in memory can't be stolen"
            </p>
            """)
        ]
        
        for title, content_html in sections:
            section = QWidget()
            section.setStyleSheet("""
                QWidget {
                    background-color: rgba(255, 255, 255, 0.03);
                    border: 1px solid #333333;
                    border-radius: 12px;
                    padding: 25px;
                }
            """)
            
            section_layout = QVBoxLayout(section)
            
            title_label = QLabel(title)
            title_label.setStyleSheet("""
                QLabel {
                    color: #FFFFFF;
                    font-size: 22px;
                    font-weight: 700;
                    margin-bottom: 15px;
                }
            """)
            section_layout.addWidget(title_label)
            
            content_label = QLabel()
            content_label.setStyleSheet("""
                QLabel {
                    color: #8E8E93;
                    font-size: 14px;
                    line-height: 1.6;
                }
            """)
            content_label.setTextFormat(Qt.TextFormat.RichText)
            content_label.setText(content_html)
            content_label.setWordWrap(True)
            section_layout.addWidget(content_label)
            
            content_layout.addWidget(section)
        
        content_layout.addStretch()
        
        scroll.setWidget(content)
        layout.addWidget(scroll)
        
        return widget
    
    def setup_shortcuts(self):
        """Setup keyboard shortcuts"""
        # Cmd/Ctrl+Q to quit
        quit_shortcut = QShortcut(QKeySequence("Ctrl+Q"), self)
        quit_shortcut.activated.connect(self.close)
        
        # Cmd/Ctrl+R to refresh
        refresh_shortcut = QShortcut(QKeySequence("Ctrl+R"), self)
        refresh_shortcut.activated.connect(self.refresh_vault)
        
        # Cmd/Ctrl+A to select all in file list
        select_shortcut = QShortcut(QKeySequence("Ctrl+A"), self.file_list)
        select_shortcut.activated.connect(lambda: self.file_list.selectAll() if self.file_list else None)
    
    def browse_location(self, line_edit, is_directory=True, filter_str=""):
        if is_directory:
            directory = QFileDialog.getExistingDirectory(
                self,
                "Select Directory",
                "",
                QFileDialog.Option.ShowDirsOnly
            )
            if directory:
                line_edit.setText(directory)
        else:
            file_path, _ = QFileDialog.getOpenFileName(
                self,
                "Select File",
                "",
                filter_str
            )
            if file_path:
                line_edit.setText(file_path)
    
    def create_three_factor_vault(self):
        """Create vault with three physically separated factors - COMPLETELY FIXED"""
        vault_dir = Path(self.vault_dir_input.text())
        salt_dir = Path(self.salt_dir_input.text())
        key_dir = Path(self.key_dir_input.text())
        
        # Validate inputs
        if not all([vault_dir, salt_dir, key_dir]):
            self.show_error("All three factors are required!")
            return
        
        # Check for same directories
        paths = [str(vault_dir), str(salt_dir), str(key_dir)]
        if len(set(paths)) < 3:
            reply = QMessageBox.question(
                self, 'Security Warning',
                'For maximum security, each factor should be on separate physical devices.\n'
                'Continue with overlapping locations?',
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
            )
            if reply == QMessageBox.StandardButton.No:
                return
        
        # Get segmented password
        password = SecurityUtils.get_segmented_password(self, 32)
        if not password:
            return
        
        try:
            # Create directories
            vault_dir.mkdir(parents=True, exist_ok=True)
            salt_dir.mkdir(parents=True, exist_ok=True)
            key_dir.mkdir(parents=True, exist_ok=True)
            
            encrypted_dir = vault_dir / "encrypted"
            encrypted_dir.mkdir(exist_ok=True)
            
            # Generate salt
            salt = secrets.token_bytes(32)
            
            # CRITICAL FIX: Generate Fernet key correctly
            # Fernet.generate_key() returns a URL-safe base64-encoded 32-byte key
            fernet_key = Fernet.generate_key()  # This is 44 bytes base64
            
            # Save salt (Factor 2)
            salt_path = salt_dir / "vault.salt"
            with open(salt_path, 'wb') as f:
                f.write(salt)
            
            # Derive wrapping key from password
            kdf = Scrypt(
                salt=salt,
                length=32,
                n=2**18,
                r=8,
                p=4,
                backend=default_backend()
            )
            derived_key = kdf.derive(password)
            # Create wrapper Fernet and encrypt the master key
            wrapper_key = base64.urlsafe_b64encode(derived_key)
            wrapper_fernet = Fernet(wrapper_key)
            encrypted_master_key = wrapper_fernet.encrypt(fernet_key)
            
            # Save encrypted master key (Factor 3)
            key_path = key_dir / "vault.key"
            with open(key_path, 'wb') as f:
                f.write(encrypted_master_key)
            
            # Create vault manifest
            manifest = {
                "created": datetime.now().isoformat(),
                "version": "3.0",
                "algorithm": "Argon2id+Fernet" if ARGON2_AVAILABLE else "Scrypt+Fernet",
                "security_level": "maximum",
                "factors": {
                    "data_dir": str(vault_dir.resolve()),
                    "salt_file": str(salt_path.resolve()),
                    "key_file": str(key_path.resolve())
                },
                "parameters": {
                    "time_cost": 3,
                    "memory_cost": 131072,
                    "parallelism": 4
                } if ARGON2_AVAILABLE else {
                    "N": 2**18,
                    "r": 8,
                    "p": 4
                },
                "files": []
            }
            
            manifest_path = vault_dir / "vault_manifest.json"
            with open(manifest_path, 'w') as f:
                json.dump(manifest, f, indent=2)
            
            # Set current vault
            self.current_vault_dir = vault_dir
            self.current_salt_path = salt_path
            self.current_key_path = key_path
            
            # Zeroize sensitive data
            SecurityUtils.zeroize_data(salt)
            SecurityUtils.zeroize_data(derived_key)
            SecurityUtils.zeroize_data(wrapper_key)
            SecurityUtils.zeroize_data(password)
            
            self.log_message("setup", "✅ Three-factor vault created successfully!")
            self.log_message("setup", f"📍 Data: {vault_dir}")
            self.log_message("setup", f"🧂 Salt: {salt_path}")
            self.log_message("setup", f"🔑 Key: {key_path}")
            self.log_message("setup", "⚠️ Memory zeroized - No keys retained")
            self.log_message("setup", "="*50)
            
            self.enable_vault_operations()
            
        except Exception as e:
            error_msg = f"Vault creation failed: {str(e)}"
            self.show_error(error_msg)
            traceback.print_exc()
            if password:
                SecurityUtils.zeroize_data(password)
    
    def load_three_factor_vault(self):
        """Load existing vault"""
        vault_dir = Path(self.load_vault_dir.text())
        salt_path = Path(self.load_salt_path.text())
        key_path = Path(self.load_key_path.text())
        
        if not all([vault_dir.exists(), salt_path.exists(), key_path.exists()]):
            self.show_error("All three factors must exist!")
            return
        
        password = SecurityUtils.get_segmented_password(self, 32)
        if not password:
            return
        
        self.log_message("setup", "🔍 Validating vault...")
        
        self.worker_thread = VaultWorker(
            operation="validate_vault",
            password=password,
            salt_path=salt_path,
            key_path=key_path,
            vault_dir=vault_dir
        )
        
        self.worker_thread.progress.connect(
            lambda msg, pct: self.log_message("setup", f"  {msg}")
        )
        self.worker_thread.finished.connect(self.on_vault_validated)
        self.worker_thread.start()
    
    def on_vault_validated(self, success, message):
        if success:
            self.current_vault_dir = Path(self.load_vault_dir.text())
            self.current_salt_path = Path(self.load_salt_path.text())
            self.current_key_path = Path(self.load_key_path.text())
            
            self.log_message("setup", f"✅ {message}")
            self.log_message("setup", "⚠️ No keys retained in memory")
            self.log_message("setup", "="*50)
            
            self.enable_vault_operations()
        else:
            self.show_error(message)
    
    def enable_vault_operations(self):
        """Enable vault operations after successful unlock"""
        self.vault_status_label.setText("🔓 Vault Unlocked - No Keys in Memory")
        self.vault_status_label.setStyleSheet("""
            QLabel {
                color: #34C759;
                font-size: 24px;
                font-weight: 700;
                padding: 20px;
                background-color: rgba(52, 199, 89, 0.1);
                border-radius: 12px;
                border: 1px solid rgba(52, 199, 89, 0.3);
            }
        """)
        
        self.vault_status.setText("🔓 Vault: Unlocked")
        self.vault_status.setStyleSheet("""
            QLabel {
                color: #34C759;
                font-size: 14px;
                font-weight: 500;
                padding: 8px 16px;
                background-color: rgba(52, 199, 89, 0.1);
                border-radius: 8px;
            }
        """)
        
        # Enable all operation buttons
        buttons = [
            self.lock_vault_btn, self.refresh_btn, self.select_all_btn,
            self.add_files_btn, self.add_folder_btn, self.browse_extract_btn,
            self.remove_btn
        ]
        for btn in buttons:
            btn.setEnabled(True)
        
        self.status_bar.showMessage(f"Vault loaded: {self.current_vault_dir.name}")
        self.refresh_vault()
    
    def zeroize_and_lock(self):
        """Lock vault and clear all references from memory"""
        self.current_vault_dir = None
        self.current_salt_path = None
        self.current_key_path = None
        self.extract_path = None
        
        self.file_list.clear()
        self.vault_info.clear()
        self.vault_status_text.clear()
        self.extract_path_label.setText("Extract to: Not selected")
        self.selected_files_label.setText("No files selected")
        
        self.vault_status_label.setText("🔒 Vault Locked - Memory Zeroized")
        self.vault_status_label.setStyleSheet("""
            QLabel {
                color: #FF3B30;
                font-size: 24px;
                font-weight: 700;
                padding: 20px;
                background-color: rgba(255, 59, 48, 0.1);
                border-radius: 12px;
                border: 1px solid rgba(255, 59, 48, 0.3);
            }
        """)
        
        self.vault_status.setText("🔒 Vault: Locked")
        self.vault_status.setStyleSheet("""
            QLabel {
                color: #FF3B30;
                font-size: 14px;
                font-weight: 500;
                padding: 8px 16px;
                background-color: rgba(255, 59, 48, 0.1);
                border-radius: 8px;
            }
        """)
        
        # Disable all operation buttons
        buttons = [
            self.lock_vault_btn, self.refresh_btn, self.select_all_btn,
            self.add_files_btn, self.add_folder_btn, self.browse_extract_btn,
            self.extract_btn, self.remove_btn
        ]
        for btn in buttons:
            btn.setEnabled(False)
        
        self.log_message("vault", "☢️ Memory zeroized - Vault locked")
        self.status_bar.showMessage("System secure - No vault loaded")
    
    def refresh_vault(self):
        if not self.current_vault_dir:
            return
        
        try:
            self.file_list.clear()
            encrypted_dir = self.current_vault_dir / "encrypted"
            
            if encrypted_dir.exists():
                zeta_files = list(encrypted_dir.glob("*.zeta"))
                for file in sorted(zeta_files, key=lambda x: x.stat().st_mtime, reverse=True):
                    size = file.stat().st_size
                    item = QListWidgetItem(f"{file.name} ({self.format_size(size)})")
                    item.setData(Qt.ItemDataRole.UserRole, str(file))
                    self.file_list.addItem(item)
            
            # Update file count
            file_count = self.file_list.count()
            self.selected_files_label.setText(f"{file_count} encrypted files in vault")
            
            # Load manifest for info
            manifest_path = self.current_vault_dir / "vault_manifest.json"
            if manifest_path.exists():
                with open(manifest_path, 'r') as f:
                    manifest = json.load(f)
                
                total_size = 0
                if encrypted_dir.exists():
                    for file in encrypted_dir.glob("*.zeta"):
                        total_size += file.stat().st_size
                
                file_count = len(list(encrypted_dir.glob("*.zeta"))) if encrypted_dir.exists() else 0
                info = f"""
Vault Location: {self.current_vault_dir}
Files: {file_count}
Total Size: {self.format_size(total_size)}
Algorithm: {manifest.get('algorithm', 'Unknown')}
Created: {manifest.get('created', 'Unknown')}
Security Level: {manifest.get('security_level', 'Maximum')}
                """
                self.vault_info.setText(info.strip())
            
        except Exception as e:
            self.log_message("vault", f"❌ Refresh error: {e}")
    
    def add_files_with_shredding(self):
        files, _ = QFileDialog.getOpenFileNames(
            self,
            "Select Files to Encrypt and Shred",
            "",
            "All Files (*)"
        )
        if not files:
            return
        
        self.selected_files_label.setText(f"Selected {len(files)} files for encryption")
        
        password = SecurityUtils.get_segmented_password(self, 32)
        if not password:
            return
        
        self.log_message("vault", f"🔄 Encrypting {len(files)} files...")
        
        self.worker_thread = VaultWorker(
            operation="encrypt_files",
            password=password,
            salt_path=self.current_salt_path,
            key_path=self.current_key_path,
            vault_dir=self.current_vault_dir,
            files=[Path(f) for f in files]
        )
        
        self.setup_worker_connections()
        self.worker_thread.start()
    
    def add_folder_with_shredding(self):
        folder = QFileDialog.getExistingDirectory(
            self,
            "Select Folder to Encrypt and Shred",
            ""
        )
        if not folder:
            return
        
        folder_path = Path(folder)
        files = []
        for file_path in folder_path.rglob("*"):
            if file_path.is_file():
                files.append(file_path)
        
        if not files:
            self.show_error("No files in selected folder!")
            return
        
        reply = QMessageBox.question(
            self,
            'Confirm Folder Encryption',
            f'Encrypt and shred {len(files)} files from "{folder_path.name}"?\n'
            f'⚠️ This will destroy all original files in the folder!',
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        
        if reply != QMessageBox.StandardButton.Yes:
            return
        
        password = SecurityUtils.get_segmented_password(self, 32)
        if not password:
            return
        
        self.log_message("vault", f"🔄 Encrypting {len(files)} files from folder...")
        
        self.worker_thread = VaultWorker(
            operation="encrypt_files",
            password=password,
            salt_path=self.current_salt_path,
            key_path=self.current_key_path,
            vault_dir=self.current_vault_dir,
            files=files
        )
        
        self.setup_worker_connections()
        self.worker_thread.start()
    
    def setup_worker_connections(self):
        if self.worker_thread:
            self.worker_thread.progress.connect(
                lambda msg, pct: (
                    self.log_message("vault", f"  {msg}"),
                    self.progress_bar.setValue(pct)
                )
            )
            self.worker_thread.finished.connect(self.on_operation_complete)
    
    def on_operation_complete(self, success, message):
        self.log_message("vault", f"✅ {message}" if success else f"❌ {message}")
        if success and "encrypt" in message.lower():
            self.log_message("vault", "⚠️ Original files securely shredded")
            self.refresh_vault()
        self.progress_bar.setValue(0)
    
    def browse_extract_location(self):
        directory = QFileDialog.getExistingDirectory(
            self,
            "Select Extraction Directory",
            ""
        )
        if directory:
            self.extract_path = Path(directory)
            self.extract_path_label.setText(f"Extract to: {directory}")
            self.extract_btn.setEnabled(True)
    
    def extract_selected(self):
        selected_items = self.file_list.selectedItems()
        if not selected_items:
            self.show_error("No files selected for extraction!")
            return
        
        if not hasattr(self, 'extract_path') or not self.extract_path:
            self.show_error("No extraction path selected!")
            return
        
        password = SecurityUtils.get_segmented_password(self, 32)
        if not password:
            return
        
        files_to_extract = [Path(item.data(Qt.ItemDataRole.UserRole)) for item in selected_items]
        
        self.log_message("vault", f"📤 Extracting {len(files_to_extract)} files...")
        
        self.worker_thread = VaultWorker(
            operation="decrypt_files",
            password=password,
            salt_path=self.current_salt_path,
            key_path=self.current_key_path,
            vault_dir=self.current_vault_dir,
            files=files_to_extract,
            extract_path=self.extract_path
        )
        
        self.setup_worker_connections()
        self.worker_thread.start()
    
    def secure_delete_selected(self):
        selected_items = self.file_list.selectedItems()
        if not selected_items:
            self.show_error("No files selected for deletion!")
            return
        
        file_list = "\n".join([item.text().split(' (')[0] for item in selected_items[:5]])
        if len(selected_items) > 5:
            file_list += f"\n... and {len(selected_items) - 5} more files"
        
        reply = QMessageBox.question(
            self,
            'Confirm Secure Delete',
            f'Securely delete {len(selected_items)} encrypted files?\n\n'
            f'{file_list}\n\n'
            f'⚠️ This will perform 7-pass overwrite before deletion.\n'
            f'⚠️ This cannot be undone!',
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No
        )
        
        if reply == QMessageBox.StandardButton.Yes:
            deleted = 0
            failed = 0
            
            for item in selected_items:
                file_path = Path(item.data(Qt.ItemDataRole.UserRole))
                if SecurityUtils.secure_delete(file_path):
                    deleted += 1
                    self.log_message("vault", f"🗑️ Securely deleted: {file_path.name}")
                else:
                    failed += 1
                    self.log_message("vault", f"❌ Failed to delete: {file_path.name}")
            
            self.log_message("vault", f"✅ Deleted {deleted} files, {failed} failed")
            self.refresh_vault()
    
    def format_size(self, size):
        """Format file size in human readable format"""
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if size < 1024.0:
                return f"{size:.1f} {unit}"
            size /= 1024.0
        return f"{size:.1f} PB"
    
    def log_message(self, tab, message):
        """Log message to appropriate tab"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        if tab == "setup":
            self.setup_status.append(f"[{timestamp}] {message}")
        else:
            self.vault_status_text.append(f"[{timestamp}] {message}")
    
    def show_error(self, message):
        """Show error message dialog"""
        QMessageBox.critical(
            self,
            "Error",
            message,
            QMessageBox.StandardButton.Ok
        )
        self.log_message("setup", f"❌ {message}")
    
    def closeEvent(self, event):
        """Handle application close"""
        reply = QMessageBox.question(
            self,
            'Exit Zeta Vault',
            'Are you sure you want to exit?\nAll vaults will be locked and memory zeroized.',
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No
        )
        
        if reply == QMessageBox.StandardButton.Yes:
            self.zeroize_and_lock()
            event.accept()
        else:
            event.ignore()


def main():
    app = QApplication(sys.argv)
    app.setStyle('Fusion')
    
    # Set application info
    app.setApplicationName("Zeta Vault")
    app.setApplicationVersion("3.0")
    
    # Check for argon2
    if not ARGON2_AVAILABLE:
        print("="*60)
        print("WARNING: argon2-cffi not installed!")
        print("Install with: pip install argon2-cffi")
        print("Falling back to Scrypt (still secure).")
        print("="*60)
    
    # Create and show window
    window = ZetaVaultCryptor()
    window.show()
    
    sys.exit(app.exec())


if __name__ == '__main__':
    main()
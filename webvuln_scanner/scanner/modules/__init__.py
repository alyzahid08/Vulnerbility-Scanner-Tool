from .recon import ReconModule
from .headers_check import SecurityHeadersModule
from .xss_scanner import XSSModule
from .sqli_scanner import SQLiModule

ALL_MODULES = {
    "recon": ReconModule,
    "headers": SecurityHeadersModule,
    "xss": XSSModule,
    "sqli": SQLiModule,
}

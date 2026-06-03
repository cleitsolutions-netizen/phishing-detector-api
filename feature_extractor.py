import re
from urllib.parse import urlparse

def get_count(url, char):
    return url.count(char)

def get_ratio(numerator, denominator):
    return numerator / denominator if denominator > 0 else 0

def extract_features(url: str) -> dict:
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    path = parsed.path or ""
    
    # 1. Initialize dictionary with all 89 keys set to 0 by default
    # This ensures your model never crashes due to a missing key
    features = {
        'length_url': len(url),
        'length_hostname': len(hostname),
        'ip': 1 if re.match(r'\d+\.\d+\.\d+\.\d+', hostname) else 0,
        'nb_dots': get_count(url, '.'),
        'nb_hyphens': get_count(url, '-'),
        'nb_at': get_count(url, '@'),
        'nb_qm': get_count(url, '?'),
        'nb_and': get_count(url, '&'),
        'nb_or': get_count(url, '|'),
        'nb_eq': get_count(url, '='),
        'nb_underscore': get_count(url, '_'),
        'nb_tilde': get_count(url, '~'),
        'nb_percent': get_count(url, '%'),
        'nb_slash': get_count(url, '/'),
        'nb_star': get_count(url, '*'),
        'nb_colon': get_count(url, ':'),
        'nb_comma': get_count(url, ','),
        'nb_semicolumn': get_count(url, ';'),
        'nb_dollar': get_count(url, '$'),
        'nb_space': get_count(url, ' '),
        'nb_www': 1 if 'www' in hostname else 0,
        'nb_com': 1 if '.com' in url else 0,
        'nb_dslash': get_count(url, '//'),
        'http_in_path': 1 if 'http' in path else 0,
        'https_token': 1 if parsed.scheme == 'https' else 0,
        'ratio_digits_url': get_ratio(len(re.findall(r'\d', url)), len(url)),
        'ratio_digits_host': get_ratio(len(re.findall(r'\d', hostname)), len(hostname) if hostname else 1),
        'punycode': 1 if 'xn--' in hostname else 0,
        'port': 1 if parsed.port else 0,
        'tld_in_path': 1 if len(path) > 1 else 0,
        'tld_in_subdomain': 0, # Requires complex TLD list
        'abnormal_subdomain': 0,
        'nb_subdomains': hostname.count('.') - 1 if hostname.count('.') > 0 else 0,
        'prefix_suffix': 1 if '-' in hostname else 0,
        'random_domain': 0, # Requires entropy calculation
        'shortening_service': 1 if any(x in hostname for x in ['bit.ly', 't.co', 'goo.gl']) else 0,
        'path_extension': 1 if '.' in path else 0,
        'nb_redirection': 0, # Requires real-time HTTP header check
        'nb_external_redirection': 0,
        'length_words_raw': len(re.findall(r'\w+', url)),
        'char_repeat': 1 if re.search(r'(.)\1{2,}', url) else 0, # Repeated chars
        'shortest_words_raw': 0,
        'shortest_word_host': 0,
        'shortest_word_path': 0,
        'longest_words_raw': 0,
        'longest_word_host': 0,
        'longest_word_path': 0,
        'avg_words_raw': 0,
        'avg_word_host': 0,
        'avg_word_path': 0,
        'phish_hints': 1 if any(x in url.lower() for x in ['login', 'verify', 'update', 'account']) else 0,
        'domain_in_brand': 0,
        'brand_in_subdomain': 0,
        'brand_in_path': 0,
        'suspecious_tld': 1 if any(x in hostname for x in ['.zip', '.xyz', '.top']) else 0,
        'statistical_report': 0,
        'nb_hyperlinks': 0, # These 35+ require scraping the page content, not just the URL
        'ratio_intHyperlinks': 0,
        'ratio_extHyperlinks': 0,
        'ratio_nullHyperlinks': 0,
        'nb_extCSS': 0,
        'ratio_intRedirection': 0,
        'ratio_extRedirection': 0,
        'ratio_intErrors': 0,
        'ratio_extErrors': 0,
        'login_form': 0, 
        'external_favicon': 0,
        'links_in_tags': 0,
        'submit_email': 0,
        'ratio_intMedia': 0,
        'ratio_extMedia': 0,
        'sfh': 0,
        'iframe': 0,
        'popup_window': 0,
        'safe_anchor': 0,
        'onmouseover': 0,
        'right_clic': 0,
        'empty_title': 0,
        'domain_in_title': 0,
        'domain_with_copyright': 0,
        'whois_registered_domain': 0,
        'domain_registration_length': 0,
        'domain_age': 0,
        'web_traffic': 0,
        'dns_record': 0,
        'google_index': 0,
        'page_rank': 0
    }
    
    return features
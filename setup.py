from setuptools import setup, find_packages

setup(
    name='webhawk',
    version='1.0.0',
    packages=find_packages(),
    scripts=['webhawk.py'],
    install_requires=[
        'requests>=2.31.0',
        'rich>=13.7.0'
    ],
    author='Declan',
    description='An authorized web reconnaissance and LFI testing tool.',
    url='https://github.com/declanmiddleton/webhawk',
    classifiers=[
        'Programming Language :: Python :: 3',
        'License :: OSI Approved :: MIT License',
    ],
)

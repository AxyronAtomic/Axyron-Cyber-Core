import unittest
from core.permissions.tool_schema import validate_schema, ToolSchemaError

class ToolSchemaAdversarialTests(unittest.TestCase):
    def test_rejects_additional_properties(self):
        with self.assertRaises(ToolSchemaError):
            validate_schema({'a':1,'b':2},{'type':'object','properties':{'a':{'type':'integer'}},'additionalProperties':False})
    def test_rejects_wrong_types_and_long_string(self):
        with self.assertRaises(ToolSchemaError):
            validate_schema({'x':'1'},{'type':'object','properties':{'x':{'type':'integer'}}})
        with self.assertRaises(ToolSchemaError):
            validate_schema('A'*10,{'type':'string','maxLength':5})
    def test_allows_valid_payload(self):
        validate_schema({'q':'ok','n':1},{'type':'object','required':['q'],'properties':{'q':{'type':'string'},'n':{'type':'integer'}},'additionalProperties':False})

if __name__=='__main__': unittest.main()
